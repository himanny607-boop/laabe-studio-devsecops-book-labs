#!/usr/bin/env python3
"""Zero-Dependency OAuth 2.1, OIDC, PKCE (RFC 7636) & DPoP (RFC 9449) Offline Auditor.

Implements deterministic, offline security auditing of OAuth 2.1 authorization
requests, PKCE S256 exchanges, redirect URI matching, DPoP proof-of-possession
bindings, refresh token rotation state machines, and OIDC Discovery metadata
using only the Python 3.11+ standard library.

Exit Codes:
    0: Pass (no findings at or above the configured severity threshold)
    1: Policy failure (one or more findings at or above threshold)
    2: Input, I/O, or CLI invocation error
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

try:
    from jwt_jose_auditor import (
        AuditFinding,
        AuditReport,
        PRIVATE_JWK_FIELDS,
        Severity,
        b64url_encode,
        shannon_entropy_bits_per_char,
        strict_b64url_decode,
    )
except ImportError:
    from code_samples.jwt_jose_auditor import (  # type: ignore[no-redef]
        AuditFinding,
        AuditReport,
        PRIVATE_JWK_FIELDS,
        Severity,
        b64url_encode,
        shannon_entropy_bits_per_char,
        strict_b64url_decode,
    )


OAUTH_TOOL_NAME = "ZeroDep-OAuth21-PKCE-Auditor"
OAUTH_TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
ALLOWED_DPOP_ALGS = frozenset({"ES256", "ES384", "ES512", "EdDSA", "PS256", "PS384", "PS512", "RS256"})
OVERPRIVILEGED_SCOPES = frozenset(
    {"*", "all", "admin", "admin:*", "root", "superuser", "full_access", "read:all", "write:all", "global"}
)

OAUTH_RULE_CATALOG: dict[str, dict[str, str]] = {
    "OAUTH-001": {
        "name": "DeprecatedImplicitGrant",
        "severity": "CRITICAL",
        "short": "Deprecated OAuth 2.0 Implicit flow (response_type containing 'token') detected.",
        "remediation": "Migrate to Authorization Code flow with PKCE S256; never issue access tokens in URL fragments.",
    },
    "OAUTH-002": {
        "name": "DeprecatedRopcGrant",
        "severity": "CRITICAL",
        "short": "Deprecated Resource Owner Password Credentials (grant_type=password) detected.",
        "remediation": "Remove grant_type=password and migrate clients to Authorization Code + PKCE or Client Credentials.",
    },
    "OAUTH-003": {
        "name": "MissingOrWeakPkceMethod",
        "severity": "CRITICAL",
        "short": "PKCE is omitted or uses the insecure 'plain' challenge method instead of 'S256'.",
        "remediation": "Mandate PKCE with code_challenge_method=S256 for all authorization code clients (OAuth 2.1 Section 4.1).",
    },
    "OAUTH-004": {
        "name": "WeakPkceCodeVerifier",
        "severity": "HIGH",
        "short": "PKCE code_verifier violates RFC 7636 length, charset, or minimum entropy requirements.",
        "remediation": "Generate code_verifier from at least 32 bytes (256 bits) of CSPRNG output encoded as unpadded Base64URL (43-128 chars).",
    },
    "OAUTH-005": {
        "name": "PkceChallengeMismatch",
        "severity": "CRITICAL",
        "short": "PKCE S256 challenge does not cryptographically match the presented code_verifier.",
        "remediation": "Reject the token exchange immediately and log a potential authorization code interception attempt.",
    },
    "OAUTH-006": {
        "name": "UnsafeOrUnmatchedRedirectUri",
        "severity": "CRITICAL",
        "short": "Redirect URI contains wildcards, non-HTTPS scheme, fragment, traversal, or fails exact matching.",
        "remediation": "Enforce exact byte-for-byte redirect URI matching against pre-registered HTTPS (or loopback) URIs without wildcards.",
    },
    "OAUTH-007": {
        "name": "WeakOrReplayedStateParameter",
        "severity": "HIGH",
        "short": "Authorization 'state' parameter is missing, low-entropy, or replayed.",
        "remediation": "Generate an unpredictable >=128-bit per-request 'state' bound to the user-agent session and consume it once.",
    },
    "OAUTH-008": {
        "name": "WeakOrReplayedOidcNonce",
        "severity": "HIGH",
        "short": "OIDC 'nonce' parameter is missing, low-entropy, or replayed on an openid request.",
        "remediation": "Require a high-entropy single-use 'nonce' for OIDC flows and verify it inside the returned ID Token.",
    },
    "OAUTH-009": {
        "name": "InvalidDpopProofHeader",
        "severity": "CRITICAL",
        "short": "DPoP proof JWT header fails RFC 9449 'typ', asymmetric 'alg', or public 'jwk' rules.",
        "remediation": "Require typ='dpop+jwt', an asymmetric allowlisted algorithm, and a public-only embedded JWK.",
    },
    "OAUTH-010": {
        "name": "InvalidDpopProofClaims",
        "severity": "CRITICAL",
        "short": "DPoP proof fails 'htm', 'htu', 'jti' replay, or 'iat' freshness binding validation.",
        "remediation": "Bind DPoP proofs strictly to the exact HTTP method, normalized URI, fresh iat window, and single-use jti cache.",
    },
    "OAUTH-011": {
        "name": "DpopTokenOrThumbprintMismatch",
        "severity": "CRITICAL",
        "short": "DPoP 'ath' access token hash or RFC 7638 'cnf.jkt' thumbprint binding failed.",
        "remediation": "Verify ath == BASE64URL(SHA256(access_token)) and cnf.jkt == JWK Thumbprint using constant-time comparison.",
    },
    "OAUTH-012": {
        "name": "RefreshTokenReuseOrNoRotation",
        "severity": "CRITICAL",
        "short": "Refresh token reuse detected or rotation disabled on public client session.",
        "remediation": "Enforce single-use rotating refresh tokens and revoke the entire token family immediately upon reuse detection.",
    },
    "OAUTH-013": {
        "name": "OverprivilegedOrWildcardScope",
        "severity": "HIGH",
        "short": "OAuth request grants wildcard or overly broad administrative scopes.",
        "remediation": "Apply least privilege with fine-grained resource-action scopes (e.g., orders:read) and reject wildcards.",
    },
    "OAUTH-014": {
        "name": "InsecureOidcDiscoveryTransport",
        "severity": "HIGH",
        "short": "OIDC Discovery metadata exposes non-HTTPS endpoints or inconsistent issuer URLs.",
        "remediation": "Serve all OIDC Discovery endpoints and issuer identifiers exclusively over HTTPS.",
    },
    "OAUTH-015": {
        "name": "InsecureOidcDiscoveryFlows",
        "severity": "HIGH",
        "short": "OIDC Discovery advertises deprecated Implicit/ROPC flows or weak PKCE 'plain' support.",
        "remediation": "Disable implicit/password grant types and advertise only 'S256' in code_challenge_methods_supported.",
    },
    "OAUTH-016": {
        "name": "WeakOidcSigningOrClientAuth",
        "severity": "MEDIUM",
        "short": "OIDC Discovery allows weak ID token signing ('none'/HS256) or weak client authentication.",
        "remediation": "Restrict id_token_signing_alg_values_supported to asymmetric algorithms and support private_key_jwt / tls_client_auth.",
    },
    "OAUTH-017": {
        "name": "MissingParSupportInDiscovery",
        "severity": "MEDIUM",
        "short": "OIDC Discovery omits Pushed Authorization Request (RFC 9126) endpoint or enforcement.",
        "remediation": "Enable PAR (pushed_authorization_request_endpoint) to prevent front-channel authorization parameter tampering.",
    },
    "OAUTH-018": {
        "name": "MissingDpopOrRevocationSupport",
        "severity": "MEDIUM",
        "short": "OIDC Discovery omits DPoP signing algorithm metadata or token revocation endpoint.",
        "remediation": "Publish dpop_signing_alg_values_supported and revocation_endpoint (RFC 7009) for sender-constrained lifecycle control.",
    },
}


def generate_pkce_verifier(num_bytes: int = 32) -> str:
    """Generate an RFC 7636 compliant high-entropy PKCE code_verifier (default 256 bits)."""
    if num_bytes < 32 or num_bytes > 96:
        raise ValueError("num_bytes must be between 32 and 96 (43..128 Base64URL chars).")
    return b64url_encode(secrets.token_bytes(num_bytes))


def compute_pkce_s256_challenge(code_verifier: str) -> str:
    """Compute RFC 7636 S256 code_challenge = BASE64URL(SHA256(ASCII(code_verifier)))."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return b64url_encode(digest)


def generate_pkce_pair(num_bytes: int = 32) -> tuple[str, str]:
    """Return a fresh (code_verifier, code_challenge) S256 pair."""
    verifier = generate_pkce_verifier(num_bytes)
    return verifier, compute_pkce_s256_challenge(verifier)


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    """Verify a PKCE S256 verifier/challenge pair in constant time."""
    if not PKCE_VERIFIER_RE.match(code_verifier):
        return False
    expected = compute_pkce_s256_challenge(code_verifier)
    return hmac.compare_digest(expected.encode("ascii"), code_challenge.encode("ascii"))


def compute_dpop_ath(access_token: str) -> str:
    """Compute RFC 9449 Section 4.2 'ath' = BASE64URL(SHA256(ASCII(access_token)))."""
    digest = hashlib.sha256(access_token.encode("ascii")).digest()
    return b64url_encode(digest)


def compute_jwk_thumbprint(jwk: Mapping[str, Any]) -> str:
    """Compute RFC 7638 SHA-256 JWK Thumbprint over lexicographically ordered required members."""
    kty = jwk.get("kty")
    if kty == "RSA":
        required = ("e", "kty", "n")
    elif kty == "EC":
        required = ("crv", "kty", "x", "y")
    elif kty == "OKP":
        required = ("crv", "kty", "x")
    else:
        raise ValueError(f"Unsupported public JWK kty for RFC 7638 thumbprint: {kty!r}")

    canonical_obj: dict[str, Any] = {}
    for key in required:
        if key not in jwk or not isinstance(jwk[key], str) or not jwk[key]:
            raise ValueError(f"JWK missing required thumbprint member '{key}'")
        canonical_obj[key] = jwk[key]

    canonical_json = json.dumps(canonical_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return b64url_encode(hashlib.sha256(canonical_json).digest())


def normalize_htu(uri: str) -> str:
    """Normalize HTTP URI for RFC 9449 'htu' comparison (scheme://host[:port]/path, no query/fragment)."""
    parsed = urlparse(uri)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    netloc = host if (port is None or default_port) else f"{host}:{port}"
    path = parsed.path or "/"
    return f"{scheme}://{netloc}{path}"


def _is_loopback_host(hostname: str) -> bool:
    host = hostname.strip().lower().strip("[]")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class RefreshTokenState(str, Enum):
    ACTIVE = "ACTIVE"
    ROTATED = "ROTATED"
    REVOKED = "REVOKED"


@dataclass
class RefreshTokenRecord:
    token_id: str
    family_id: str
    client_id: str
    state: RefreshTokenState = RefreshTokenState.ACTIVE
    replaced_by: str | None = None


class RefreshTokenFamilyStore:
    """Deterministic Refresh Token Rotation & Reuse Detection state machine."""

    def __init__(self) -> None:
        self._records: dict[str, RefreshTokenRecord] = {}
        self._revoked_families: set[str] = set()

    def issue_initial(self, token_id: str, family_id: str, client_id: str) -> RefreshTokenRecord:
        record = RefreshTokenRecord(token_id=token_id, family_id=family_id, client_id=client_id)
        self._records[token_id] = record
        return record

    def is_family_revoked(self, family_id: str) -> bool:
        return family_id in self._revoked_families

    def rotate(self, presented_token_id: str, new_token_id: str, client_id: str) -> tuple[bool, str]:
        """Rotate an active refresh token; revoke entire family on reuse or client mismatch."""
        rec = self._records.get(presented_token_id)
        if rec is None:
            return False, f"Unknown refresh token '{presented_token_id}'."

        if rec.family_id in self._revoked_families or rec.state == RefreshTokenState.REVOKED:
            return False, f"Refresh token family '{rec.family_id}' is already revoked."

        if rec.client_id != client_id:
            self._revoke_family(rec.family_id)
            return False, f"Client mismatch on refresh token '{presented_token_id}'; family '{rec.family_id}' revoked."

        if rec.state == RefreshTokenState.ROTATED:
            self._revoke_family(rec.family_id)
            return (
                False,
                f"Refresh token reuse detected for '{presented_token_id}'; entire family '{rec.family_id}' revoked.",
            )

        if presented_token_id == new_token_id:
            return False, "Refresh token was not rotated (new token equals presented token)."

        rec.state = RefreshTokenState.ROTATED
        rec.replaced_by = new_token_id
        self._records[new_token_id] = RefreshTokenRecord(
            token_id=new_token_id,
            family_id=rec.family_id,
            client_id=client_id,
            state=RefreshTokenState.ACTIVE,
        )
        return True, "Rotated successfully."

    def _revoke_family(self, family_id: str) -> None:
        self._revoked_families.add(family_id)
        for rec in self._records.values():
            if rec.family_id == family_id:
                rec.state = RefreshTokenState.REVOKED


@dataclass
class OAuth21Policy:
    """Configurable security baseline policy for OAuth 2.1 / OIDC / DPoP audits."""

    registered_redirect_uris: frozenset[str] = frozenset()
    allow_loopback_http: bool = True
    require_state: bool = True
    min_state_len: int = 16
    min_nonce_len: int = 16
    min_verifier_entropy: float = 3.8
    dpop_max_age_seconds: int = 60
    require_par: bool = True
    require_dpop_in_discovery: bool = True
    now_ts: int | None = None


class OAuth21Auditor:
    """Offline OAuth 2.1, PKCE, DPoP, Refresh Rotation, and OIDC Discovery auditor."""

    def __init__(self, policy: OAuth21Policy | None = None) -> None:
        self.policy = policy or OAuth21Policy()
        self._seen_states: set[str] = set()
        self._seen_nonces: set[str] = set()
        self._seen_dpop_jtis: set[str] = set()

    def audit_authorization_flow(
        self,
        flow: Mapping[str, Any],
        *,
        target: str = "oauth_flow.json",
    ) -> AuditReport:
        """Audit an authorization + token exchange flow descriptor."""
        report = AuditReport(target=target)

        response_type = str(flow.get("response_type", "")).strip()
        grant_type = str(flow.get("grant_type", "")).strip()
        client_type = str(flow.get("client_type", "public")).strip().lower()

        # OAUTH-001: Implicit grant detection
        rt_tokens = set(response_type.split())
        if "token" in rt_tokens:
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-001",
                    severity=Severity.CRITICAL,
                    message=f"Deprecated OAuth 2.0 Implicit flow detected (response_type='{response_type}').",
                    target=target,
                    field_path="response_type",
                    evidence=response_type,
                    remediation=OAUTH_RULE_CATALOG["OAUTH-001"]["remediation"],
                )
            )

        # OAUTH-002: ROPC grant detection
        if grant_type == "password":
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-002",
                    severity=Severity.CRITICAL,
                    message="Deprecated Resource Owner Password Credentials grant (grant_type='password') detected.",
                    target=target,
                    field_path="grant_type",
                    evidence=grant_type,
                    remediation=OAUTH_RULE_CATALOG["OAUTH-002"]["remediation"],
                )
            )

        # OAUTH-003 / OAUTH-004 / OAUTH-005: PKCE enforcement for authorization code flows
        is_auth_code = ("code" in rt_tokens) or (grant_type == "authorization_code")
        if is_auth_code:
            challenge = flow.get("code_challenge")
            method = flow.get("code_challenge_method")
            verifier = flow.get("code_verifier")

            if not isinstance(challenge, str) or not challenge.strip() or method != "S256":
                report.findings.append(
                    AuditFinding(
                        rule_id="OAUTH-003",
                        severity=Severity.CRITICAL,
                        message=(
                            f"PKCE S256 is required for Authorization Code flows "
                            f"(method={method!r}, challenge_present={bool(challenge)})."
                        ),
                        target=target,
                        field_path="code_challenge_method",
                        evidence=f"method={method!r}",
                        remediation=OAUTH_RULE_CATALOG["OAUTH-003"]["remediation"],
                    )
                )

            if verifier is not None:
                if not isinstance(verifier, str) or not PKCE_VERIFIER_RE.match(verifier):
                    report.findings.append(
                        AuditFinding(
                            rule_id="OAUTH-004",
                            severity=Severity.HIGH,
                            message="PKCE code_verifier violates RFC 7636 length (43-128) or unreserved character rules.",
                            target=target,
                            field_path="code_verifier",
                            evidence=f"len={len(verifier) if isinstance(verifier, str) else 'invalid'}",
                            remediation=OAUTH_RULE_CATALOG["OAUTH-004"]["remediation"],
                        )
                    )
                else:
                    ent = shannon_entropy_bits_per_char(verifier)
                    if ent < self.policy.min_verifier_entropy:
                        report.findings.append(
                            AuditFinding(
                                rule_id="OAUTH-004",
                                severity=Severity.HIGH,
                                message=(
                                    f"PKCE code_verifier has insufficient entropy "
                                    f"({ent:.2f} bits/char < {self.policy.min_verifier_entropy:.2f})."
                                ),
                                target=target,
                                field_path="code_verifier",
                                evidence=f"entropy={ent:.2f}",
                                remediation=OAUTH_RULE_CATALOG["OAUTH-004"]["remediation"],
                            )
                        )
                    elif method == "S256" and isinstance(challenge, str) and challenge:
                        if not verify_pkce_s256(verifier, challenge):
                            report.findings.append(
                                AuditFinding(
                                    rule_id="OAUTH-005",
                                    severity=Severity.CRITICAL,
                                    message="PKCE S256 verification failed: SHA256(code_verifier) != code_challenge.",
                                    target=target,
                                    field_path="code_challenge",
                                    remediation=OAUTH_RULE_CATALOG["OAUTH-005"]["remediation"],
                                )
                            )

        # OAUTH-006: Redirect URI validation
        redirect_uri = flow.get("redirect_uri")
        if redirect_uri is not None or is_auth_code:
            self._audit_redirect_uri(redirect_uri, flow.get("registered_redirect_uris"), report)

        # OAUTH-007: state parameter
        if self.policy.require_state and (is_auth_code or "token" in rt_tokens):
            state = flow.get("state")
            if not isinstance(state, str) or len(state) < self.policy.min_state_len:
                report.findings.append(
                    AuditFinding(
                        rule_id="OAUTH-007",
                        severity=Severity.HIGH,
                        message=f"Authorization 'state' is missing or shorter than {self.policy.min_state_len} characters.",
                        target=target,
                        field_path="state",
                        evidence=f"len={len(state) if isinstance(state, str) else 0}",
                        remediation=OAUTH_RULE_CATALOG["OAUTH-007"]["remediation"],
                    )
                )
            elif shannon_entropy_bits_per_char(state) < 3.0:
                report.findings.append(
                    AuditFinding(
                        rule_id="OAUTH-007",
                        severity=Severity.HIGH,
                        message="Authorization 'state' parameter has low entropy and is predictable.",
                        target=target,
                        field_path="state",
                        remediation=OAUTH_RULE_CATALOG["OAUTH-007"]["remediation"],
                    )
                )
            elif state in self._seen_states:
                report.findings.append(
                    AuditFinding(
                        rule_id="OAUTH-007",
                        severity=Severity.HIGH,
                        message="Authorization 'state' parameter replay detected across requests.",
                        target=target,
                        field_path="state",
                        evidence=state[:16],
                        remediation=OAUTH_RULE_CATALOG["OAUTH-007"]["remediation"],
                    )
                )
            else:
                self._seen_states.add(state)

        # OAUTH-008: OIDC nonce parameter
        raw_scope = flow.get("scope", "")
        scopes = raw_scope.split() if isinstance(raw_scope, str) else list(raw_scope or [])
        if "openid" in scopes:
            nonce = flow.get("nonce")
            if not isinstance(nonce, str) or len(nonce) < self.policy.min_nonce_len:
                report.findings.append(
                    AuditFinding(
                        rule_id="OAUTH-008",
                        severity=Severity.HIGH,
                        message=f"OIDC 'nonce' is missing or shorter than {self.policy.min_nonce_len} characters.",
                        target=target,
                        field_path="nonce",
                        remediation=OAUTH_RULE_CATALOG["OAUTH-008"]["remediation"],
                    )
                )
            elif shannon_entropy_bits_per_char(nonce) < 3.0:
                report.findings.append(
                    AuditFinding(
                        rule_id="OAUTH-008",
                        severity=Severity.HIGH,
                        message="OIDC 'nonce' parameter has low entropy.",
                        target=target,
                        field_path="nonce",
                        remediation=OAUTH_RULE_CATALOG["OAUTH-008"]["remediation"],
                    )
                )
            elif nonce in self._seen_nonces:
                report.findings.append(
                    AuditFinding(
                        rule_id="OAUTH-008",
                        severity=Severity.HIGH,
                        message="OIDC 'nonce' replay detected across authentication requests.",
                        target=target,
                        field_path="nonce",
                        evidence=nonce[:16],
                        remediation=OAUTH_RULE_CATALOG["OAUTH-008"]["remediation"],
                    )
                )
            else:
                self._seen_nonces.add(nonce)

        # OAUTH-012: Public client refresh token rotation policy flag
        if client_type == "public" and flow.get("refresh_token_rotation") is False:
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-012",
                    severity=Severity.CRITICAL,
                    message="Public OAuth client disables refresh token rotation (OAuth 2.1 requires rotation or sender-constraining).",
                    target=target,
                    field_path="refresh_token_rotation",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-012"]["remediation"],
                )
            )

        # OAUTH-013: Over-privileged or wildcard scopes
        for scope in scopes:
            s_lower = scope.lower()
            if s_lower in OVERPRIVILEGED_SCOPES or "*" in scope or s_lower.endswith(":all"):
                report.findings.append(
                    AuditFinding(
                        rule_id="OAUTH-013",
                        severity=Severity.HIGH,
                        message=f"Over-privileged or wildcard OAuth scope requested: '{scope}'.",
                        target=target,
                        field_path="scope",
                        evidence=scope,
                        remediation=OAUTH_RULE_CATALOG["OAUTH-013"]["remediation"],
                    )
                )

        return report

    def _audit_redirect_uri(
        self,
        redirect_uri: Any,
        flow_registered: Any,
        report: AuditReport,
    ) -> None:
        target = report.target
        if not isinstance(redirect_uri, str) or not redirect_uri.strip():
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-006",
                    severity=Severity.CRITICAL,
                    message="Missing or empty 'redirect_uri'.",
                    target=target,
                    field_path="redirect_uri",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-006"]["remediation"],
                )
            )
            return

        reasons: list[str] = []
        parsed = urlparse(redirect_uri)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname or ""

        if "*" in redirect_uri:
            reasons.append("contains wildcard '*'")
        if parsed.fragment or "#" in redirect_uri:
            reasons.append("contains URL fragment '#'")
        if ".." in parsed.path or "%2e%2e" in redirect_uri.lower():
            reasons.append("contains path traversal segment '..'")
        if parsed.username or parsed.password:
            reasons.append("contains embedded userinfo '@'")

        if scheme == "http":
            if not (self.policy.allow_loopback_http and _is_loopback_host(hostname)):
                reasons.append(f"non-HTTPS redirect URI to non-loopback host '{hostname}'")
        elif scheme != "https":
            reasons.append(f"disallowed URI scheme '{scheme}'")

        registered_set = set(self.policy.registered_redirect_uris)
        if isinstance(flow_registered, list):
            registered_set.update(str(u) for u in flow_registered)
        if registered_set and redirect_uri not in registered_set:
            reasons.append("does not exactly match any pre-registered redirect URI")

        if reasons:
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-006",
                    severity=Severity.CRITICAL,
                    message=f"Unsafe redirect_uri '{redirect_uri}': {'; '.join(reasons)}.",
                    target=target,
                    field_path="redirect_uri",
                    evidence=redirect_uri,
                    remediation=OAUTH_RULE_CATALOG["OAUTH-006"]["remediation"],
                )
            )

    def audit_dpop_proof(
        self,
        dpop_jwt: str,
        *,
        expected_htm: str,
        expected_htu: str,
        access_token: str | None = None,
        expected_cnf_jkt: str | None = None,
        target: str = "dpop.jwt",
    ) -> AuditReport:
        """Audit an RFC 9449 DPoP proof JWT and its HTTP / access token bindings."""
        report = AuditReport(target=target)
        now = self.policy.now_ts if self.policy.now_ts is not None else int(time.time())

        parts = dpop_jwt.strip().split(".")
        if len(parts) != 3:
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-009",
                    severity=Severity.CRITICAL,
                    message="DPoP proof is not a 3-segment JWS compact serialization.",
                    target=target,
                    field_path="dpop",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-009"]["remediation"],
                )
            )
            return report

        hdr_bytes, hdr_err = strict_b64url_decode(parts[0])
        pay_bytes, pay_err = strict_b64url_decode(parts[1])
        sig_bytes, sig_err = strict_b64url_decode(parts[2])
        if hdr_err or pay_err or sig_err or not hdr_bytes or not pay_bytes or not sig_bytes:
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-009",
                    severity=Severity.CRITICAL,
                    message="DPoP proof contains invalid Base64URL encoding or empty signature.",
                    target=target,
                    field_path="dpop",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-009"]["remediation"],
                )
            )
            return report

        try:
            header = json.loads(hdr_bytes.decode("utf-8"))
            payload = json.loads(pay_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-009",
                    severity=Severity.CRITICAL,
                    message="DPoP proof header or payload is not valid JSON.",
                    target=target,
                    field_path="dpop",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-009"]["remediation"],
                )
            )
            return report

        # OAUTH-009: Header rules (typ, asymmetric alg, public jwk)
        if header.get("typ") != "dpop+jwt":
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-009",
                    severity=Severity.CRITICAL,
                    message=f"DPoP header 'typ' must be 'dpop+jwt', got {header.get('typ')!r}.",
                    target=target,
                    field_path="header.typ",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-009"]["remediation"],
                )
            )

        alg = header.get("alg")
        if alg not in ALLOWED_DPOP_ALGS:
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-009",
                    severity=Severity.CRITICAL,
                    message=f"DPoP header 'alg' must be an allowlisted asymmetric algorithm, got {alg!r}.",
                    target=target,
                    field_path="header.alg",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-009"]["remediation"],
                )
            )

        jwk = header.get("jwk")
        computed_jkt: str | None = None
        if not isinstance(jwk, dict):
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-009",
                    severity=Severity.CRITICAL,
                    message="DPoP header is missing an embedded public 'jwk' object.",
                    target=target,
                    field_path="header.jwk",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-009"]["remediation"],
                )
            )
        else:
            leaked = sorted(PRIVATE_JWK_FIELDS.intersection(jwk.keys()))
            if leaked:
                report.findings.append(
                    AuditFinding(
                        rule_id="OAUTH-009",
                        severity=Severity.CRITICAL,
                        message=f"DPoP embedded 'jwk' leaks private key parameters: {', '.join(leaked)}.",
                        target=target,
                        field_path="header.jwk",
                        evidence=",".join(leaked),
                        remediation=OAUTH_RULE_CATALOG["OAUTH-009"]["remediation"],
                    )
                )
            else:
                try:
                    computed_jkt = compute_jwk_thumbprint(jwk)
                except ValueError as exc:
                    report.findings.append(
                        AuditFinding(
                            rule_id="OAUTH-009",
                            severity=Severity.CRITICAL,
                            message=f"DPoP embedded 'jwk' is invalid for RFC 7638 thumbprint: {exc}.",
                            target=target,
                            field_path="header.jwk",
                            remediation=OAUTH_RULE_CATALOG["OAUTH-009"]["remediation"],
                        )
                    )

        # OAUTH-010: htm, htu, jti, iat
        htm = payload.get("htm")
        if not isinstance(htm, str) or htm.upper() != expected_htm.upper():
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-010",
                    severity=Severity.CRITICAL,
                    message=f"DPoP 'htm' mismatch: expected '{expected_htm.upper()}', got {htm!r}.",
                    target=target,
                    field_path="payload.htm",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-010"]["remediation"],
                )
            )

        htu = payload.get("htu")
        if not isinstance(htu, str) or normalize_htu(htu) != normalize_htu(expected_htu):
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-010",
                    severity=Severity.CRITICAL,
                    message=f"DPoP 'htu' mismatch: expected '{normalize_htu(expected_htu)}', got {htu!r}.",
                    target=target,
                    field_path="payload.htu",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-010"]["remediation"],
                )
            )

        jti = payload.get("jti")
        if not isinstance(jti, str) or len(jti) < 8:
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-010",
                    severity=Severity.CRITICAL,
                    message="DPoP proof is missing a valid unique 'jti' identifier.",
                    target=target,
                    field_path="payload.jti",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-010"]["remediation"],
                )
            )
        elif jti in self._seen_dpop_jtis:
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-010",
                    severity=Severity.CRITICAL,
                    message=f"DPoP proof replay detected: 'jti' '{jti}' has already been consumed.",
                    target=target,
                    field_path="payload.jti",
                    evidence=jti,
                    remediation=OAUTH_RULE_CATALOG["OAUTH-010"]["remediation"],
                )
            )
        else:
            self._seen_dpop_jtis.add(jti)

        iat = payload.get("iat")
        if not isinstance(iat, (int, float)) or isinstance(iat, bool):
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-010",
                    severity=Severity.CRITICAL,
                    message="DPoP proof is missing numeric 'iat' timestamp.",
                    target=target,
                    field_path="payload.iat",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-010"]["remediation"],
                )
            )
        elif abs(now - iat) > self.policy.dpop_max_age_seconds:
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-010",
                    severity=Severity.CRITICAL,
                    message=(
                        f"DPoP proof 'iat' ({int(iat)}) is outside allowed freshness window "
                        f"(+/-{self.policy.dpop_max_age_seconds}s of now={now})."
                    ),
                    target=target,
                    field_path="payload.iat",
                    evidence=f"delta={int(abs(now - iat))}s",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-010"]["remediation"],
                )
            )

        # OAUTH-011: ath and cnf.jkt binding
        if access_token is not None:
            ath = payload.get("ath")
            expected_ath = compute_dpop_ath(access_token)
            if not isinstance(ath, str) or not hmac.compare_digest(ath.encode("ascii"), expected_ath.encode("ascii")):
                report.findings.append(
                    AuditFinding(
                        rule_id="OAUTH-011",
                        severity=Severity.CRITICAL,
                        message="DPoP 'ath' access token hash is missing or does not match presented access token.",
                        target=target,
                        field_path="payload.ath",
                        remediation=OAUTH_RULE_CATALOG["OAUTH-011"]["remediation"],
                    )
                )

        if expected_cnf_jkt is not None:
            if computed_jkt is None or not hmac.compare_digest(
                computed_jkt.encode("ascii"), expected_cnf_jkt.encode("ascii")
            ):
                report.findings.append(
                    AuditFinding(
                        rule_id="OAUTH-011",
                        severity=Severity.CRITICAL,
                        message="DPoP JWK thumbprint does not match access token 'cnf.jkt' sender-constraint.",
                        target=target,
                        field_path="header.jwk",
                        evidence=f"computed_jkt={computed_jkt}",
                        remediation=OAUTH_RULE_CATALOG["OAUTH-011"]["remediation"],
                    )
                )

        report.metadata["computed_jkt"] = computed_jkt
        return report

    def audit_refresh_rotation_trace(
        self,
        events: Sequence[Mapping[str, Any]],
        *,
        target: str = "rotation_trace.json",
    ) -> AuditReport:
        """Replay a sequence of refresh token issuance/rotation events to detect reuse or non-rotation."""
        report = AuditReport(target=target)
        store = RefreshTokenFamilyStore()

        for idx, event in enumerate(events):
            action = str(event.get("action", "")).lower()
            if action == "issue":
                store.issue_initial(
                    token_id=str(event["token_id"]),
                    family_id=str(event["family_id"]),
                    client_id=str(event["client_id"]),
                )
            elif action == "rotate":
                ok, reason = store.rotate(
                    presented_token_id=str(event["presented_token_id"]),
                    new_token_id=str(event["new_token_id"]),
                    client_id=str(event["client_id"]),
                )
                if not ok:
                    report.findings.append(
                        AuditFinding(
                            rule_id="OAUTH-012",
                            severity=Severity.CRITICAL,
                            message=f"Rotation event[{idx}] violation: {reason}",
                            target=target,
                            field_path=f"events[{idx}]",
                            evidence=str(event.get("presented_token_id")),
                            remediation=OAUTH_RULE_CATALOG["OAUTH-012"]["remediation"],
                        )
                    )
            else:
                report.findings.append(
                    AuditFinding(
                        rule_id="OAUTH-012",
                        severity=Severity.HIGH,
                        message=f"Unknown refresh rotation trace action at events[{idx}]: {action!r}.",
                        target=target,
                        field_path=f"events[{idx}].action",
                    )
                )
        return report

    def audit_oidc_discovery(
        self,
        metadata: Mapping[str, Any],
        *,
        target: str = "openid-configuration.json",
    ) -> AuditReport:
        """Audit an OIDC Discovery (.well-known/openid-configuration) baseline document."""
        report = AuditReport(target=target)

        # OAUTH-014: HTTPS transport for core endpoints & issuer
        url_fields = (
            "issuer",
            "authorization_endpoint",
            "token_endpoint",
            "jwks_uri",
            "userinfo_endpoint",
            "revocation_endpoint",
            "pushed_authorization_request_endpoint",
        )
        for field_name in url_fields:
            val = metadata.get(field_name)
            if val is None:
                continue
            if not isinstance(val, str) or urlparse(val).scheme.lower() != "https":
                report.findings.append(
                    AuditFinding(
                        rule_id="OAUTH-014",
                        severity=Severity.HIGH,
                        message=f"OIDC Discovery field '{field_name}' must use HTTPS: got {val!r}.",
                        target=target,
                        field_path=field_name,
                        evidence=repr(val),
                        remediation=OAUTH_RULE_CATALOG["OAUTH-014"]["remediation"],
                    )
                )

        # OAUTH-015: Deprecated grants / response types & PKCE S256
        grant_types = set(metadata.get("grant_types_supported") or [])
        response_types = set(metadata.get("response_types_supported") or [])
        pkce_methods = set(metadata.get("code_challenge_methods_supported") or [])

        if "implicit" in grant_types or any("token" in rt.split() for rt in response_types):
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-015",
                    severity=Severity.HIGH,
                    message="OIDC Discovery advertises deprecated Implicit flow ('implicit' grant or 'token' response_type).",
                    target=target,
                    field_path="response_types_supported",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-015"]["remediation"],
                )
            )
        if "password" in grant_types:
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-015",
                    severity=Severity.HIGH,
                    message="OIDC Discovery advertises deprecated ROPC ('password') grant type.",
                    target=target,
                    field_path="grant_types_supported",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-015"]["remediation"],
                )
            )
        if "S256" not in pkce_methods:
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-015",
                    severity=Severity.HIGH,
                    message="OIDC Discovery does not advertise PKCE 'S256' in code_challenge_methods_supported.",
                    target=target,
                    field_path="code_challenge_methods_supported",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-015"]["remediation"],
                )
            )
        if "plain" in pkce_methods:
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-015",
                    severity=Severity.HIGH,
                    message="OIDC Discovery advertises weak PKCE 'plain' challenge method.",
                    target=target,
                    field_path="code_challenge_methods_supported",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-015"]["remediation"],
                )
            )

        # OAUTH-016: ID Token signing algorithms & token endpoint auth methods
        id_algs = set(metadata.get("id_token_signing_alg_values_supported") or [])
        weak_id_algs = id_algs.intersection({"none", "HS256", "HS384", "HS512"})
        if weak_id_algs:
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-016",
                    severity=Severity.MEDIUM,
                    message=f"OIDC Discovery advertises weak/symmetric ID token signing algorithms: {sorted(weak_id_algs)}.",
                    target=target,
                    field_path="id_token_signing_alg_values_supported",
                    evidence=",".join(sorted(weak_id_algs)),
                    remediation=OAUTH_RULE_CATALOG["OAUTH-016"]["remediation"],
                )
            )

        auth_methods = set(metadata.get("token_endpoint_auth_methods_supported") or [])
        if auth_methods and not auth_methods.intersection({"private_key_jwt", "tls_client_auth", "self_signed_tls_client_auth"}):
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-016",
                    severity=Severity.MEDIUM,
                    message="OIDC Discovery lacks strong asymmetric client authentication (private_key_jwt / tls_client_auth).",
                    target=target,
                    field_path="token_endpoint_auth_methods_supported",
                    evidence=",".join(sorted(auth_methods)),
                    remediation=OAUTH_RULE_CATALOG["OAUTH-016"]["remediation"],
                )
            )

        # OAUTH-017: PAR support
        if self.policy.require_par and not metadata.get("pushed_authorization_request_endpoint"):
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-017",
                    severity=Severity.MEDIUM,
                    message="OIDC Discovery omits 'pushed_authorization_request_endpoint' (RFC 9126 PAR).",
                    target=target,
                    field_path="pushed_authorization_request_endpoint",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-017"]["remediation"],
                )
            )

        # OAUTH-018: DPoP & Revocation endpoint support
        if self.policy.require_dpop_in_discovery and not metadata.get("dpop_signing_alg_values_supported"):
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-018",
                    severity=Severity.MEDIUM,
                    message="OIDC Discovery omits 'dpop_signing_alg_values_supported' (RFC 9449 DPoP).",
                    target=target,
                    field_path="dpop_signing_alg_values_supported",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-018"]["remediation"],
                )
            )
        if not metadata.get("revocation_endpoint"):
            report.findings.append(
                AuditFinding(
                    rule_id="OAUTH-018",
                    severity=Severity.MEDIUM,
                    message="OIDC Discovery omits 'revocation_endpoint' (RFC 7009 token revocation).",
                    target=target,
                    field_path="revocation_endpoint",
                    remediation=OAUTH_RULE_CATALOG["OAUTH-018"]["remediation"],
                )
            )

        return report


def export_oauth_sarif(report: AuditReport) -> dict[str, Any]:
    """Export OAuth 2.1 AuditReport to SARIF 2.1.0 using OAUTH_RULE_CATALOG metadata."""
    rules = []
    seen: set[str] = set()
    for finding in report.findings:
        if finding.rule_id in seen:
            continue
        seen.add(finding.rule_id)
        meta = OAUTH_RULE_CATALOG.get(finding.rule_id, {})
        rules.append(
            {
                "id": finding.rule_id,
                "name": meta.get("name", finding.rule_id),
                "shortDescription": {"text": meta.get("short", finding.message)},
                "help": {"text": meta.get("remediation", finding.remediation)},
                "properties": {
                    "tags": ["security", "oauth21", "oidc", "pkce", "dpop"],
                },
            }
        )

    results = [
        {
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level,
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.target},
                        "region": {"startLine": 1},
                    },
                    "logicalLocations": [
                        {"fullyQualifiedName": f.field_path or f.target, "kind": "member"}
                    ],
                }
            ],
            "properties": {"severity": f.severity.value, "evidence": f.evidence},
        }
        for f in report.findings
    ]

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": OAUTH_TOOL_NAME,
                        "version": OAUTH_TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/tools/",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oauth21_pkce_auditor",
        description="Zero-Dependency OAuth 2.1 / PKCE / DPoP / OIDC Discovery Offline Security Auditor.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--flow-file", help="Path to JSON file describing an OAuth 2.1 authorization/token flow.")
    mode.add_argument("--discovery-file", help="Path to OIDC .well-known/openid-configuration JSON file.")
    mode.add_argument("--dpop-file", help="Path to JSON bundle containing dpop_jwt, htm, htu, access_token, cnf_jkt.")
    mode.add_argument("--rotation-trace-file", help="Path to JSON array of refresh token rotation trace events.")

    parser.add_argument("--registered-redirect-uris", help="Comma-separated exact redirect URI allowlist.")
    parser.add_argument("--now-ts", type=int, help="Override Unix epoch timestamp for deterministic checks.")
    parser.add_argument("--format", choices=("json", "markdown", "sarif"), default="json")
    parser.add_argument("--fail-on", choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"), default="HIGH")
    parser.add_argument("--output", help="Optional output file path.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_cli_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2

    reg_uris = (
        frozenset(u.strip() for u in args.registered_redirect_uris.split(",") if u.strip())
        if args.registered_redirect_uris
        else frozenset()
    )
    policy = OAuth21Policy(registered_redirect_uris=reg_uris, now_ts=args.now_ts)
    auditor = OAuth21Auditor(policy=policy)

    try:
        if args.flow_file:
            p = Path(args.flow_file)
            data = json.loads(p.read_text(encoding="utf-8"))
            report = auditor.audit_authorization_flow(data, target=p.name)
        elif args.discovery_file:
            p = Path(args.discovery_file)
            data = json.loads(p.read_text(encoding="utf-8"))
            report = auditor.audit_oidc_discovery(data, target=p.name)
        elif args.dpop_file:
            p = Path(args.dpop_file)
            data = json.loads(p.read_text(encoding="utf-8"))
            report = auditor.audit_dpop_proof(
                data["dpop_jwt"],
                expected_htm=data["htm"],
                expected_htu=data["htu"],
                access_token=data.get("access_token"),
                expected_cnf_jkt=data.get("cnf_jkt"),
                target=p.name,
            )
        else:
            p = Path(args.rotation_trace_file)
            data = json.loads(p.read_text(encoding="utf-8"))
            report = auditor.audit_refresh_rotation_trace(data, target=p.name)
    except (OSError, json.JSONDecodeError, KeyError) as exc:
        print(f"ERROR: Failed to process input: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = report.to_json()
    elif args.format == "markdown":
        rendered = report.to_markdown()
    else:
        rendered = json.dumps(export_oauth_sarif(report), indent=2)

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
