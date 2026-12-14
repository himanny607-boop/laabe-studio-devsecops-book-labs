#!/usr/bin/env python3
"""
Book312 Companion Lab (Lab #109) -- Module 2:
GitHub Actions OIDC Federation JWT Claim Verifier, jti Anti-Replay Cache,
Trust-Policy Evaluator, Scoped Ephemeral Cloud STS Broker & Runner Egress Guard.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
from dataclasses import dataclass
from typing import Any


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode((segment + pad).encode("ascii"))


@dataclass(frozen=True)
class OidcTrustPolicy:
    expected_issuer: str
    expected_audience: str
    allowed_repo_owner: str
    allowed_repositories: frozenset[str]
    allowed_refs: frozenset[str]
    allowed_environments: frozenset[str]
    allowed_job_workflow_refs: frozenset[str]
    max_token_ttl_seconds: int = 600
    require_protected_ref: bool = True


class GhaOidcFederationEngine:
    def __init__(self, oidc_signing_key: bytes, sts_secret: bytes) -> None:
        self._oidc_key = oidc_signing_key
        self._sts_secret = sts_secret
        self._seen_jti: set[str] = set()
        self._revoked_sessions: set[str] = set()

    def mint_test_oidc_jwt(self, claims: dict[str, Any], alg: str = "HS256") -> str:
        header = {"alg": alg, "typ": "JWT", "kid": "gha-oidc-2027-01"}
        h_seg = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        p_seg = _b64url_encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_seg}.{p_seg}".encode("ascii")
        sig = hmac.new(self._oidc_key, signing_input, hashlib.sha256).digest()
        return f"{h_seg}.{p_seg}.{_b64url_encode(sig)}"

    def verify_and_exchange(
        self,
        *,
        jwt_token: str,
        policy: OidcTrustPolicy,
        requested_role: str,
        now_ts: int,
        session_ttl_s: int = 300,
    ) -> dict[str, Any]:
        parts = jwt_token.split(".")
        if len(parts) != 3:
            return {"allowed": False, "reason": "MALFORMED_JWT"}
        h_seg, p_seg, s_seg = parts
        try:
            header = json.loads(_b64url_decode(h_seg).decode("utf-8"))
            claims = json.loads(_b64url_decode(p_seg).decode("utf-8"))
            raw_sig = _b64url_decode(s_seg)
        except Exception:
            return {"allowed": False, "reason": "JWT_DECODE_ERROR"}

        if header.get("alg") != "HS256":
            return {"allowed": False, "reason": f"DISALLOWED_ALG:{header.get('alg')}"}

        expected_sig = hmac.new(self._oidc_key, f"{h_seg}.{p_seg}".encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(raw_sig, expected_sig):
            return {"allowed": False, "reason": "INVALID_JWT_SIGNATURE"}

        # Standard time & replay checks
        jti = str(claims.get("jti", ""))
        if not jti:
            return {"allowed": False, "reason": "MISSING_JTI"}
        if jti in self._seen_jti:
            return {"allowed": False, "reason": "OIDC_JTI_REPLAY_DETECTED"}

        iat = claims.get("iat")
        exp = claims.get("exp")
        nbf = claims.get("nbf", iat)
        if not isinstance(iat, int) or not isinstance(exp, int) or not isinstance(nbf, int):
            return {"allowed": False, "reason": "INVALID_TIME_CLAIMS"}
        if exp <= iat or (exp - iat) > policy.max_token_ttl_seconds:
            return {"allowed": False, "reason": "OIDC_TTL_EXCEEDS_POLICY"}
        if now_ts > exp or now_ts < nbf - 5:
            return {"allowed": False, "reason": "OIDC_TOKEN_EXPIRED_OR_NOT_YET_VALID"}

        # Strict GitHub OIDC claim checks
        if claims.get("iss") != policy.expected_issuer:
            return {"allowed": False, "reason": "ISSUER_MISMATCH"}
        if claims.get("aud") != policy.expected_audience:
            return {"allowed": False, "reason": "AUDIENCE_MISMATCH"}
        if claims.get("repository_owner") != policy.allowed_repo_owner:
            return {"allowed": False, "reason": "REPO_OWNER_MISMATCH"}

        repo = str(claims.get("repository", ""))
        if repo not in policy.allowed_repositories:
            return {"allowed": False, "reason": f"REPO_NOT_ALLOWED:{repo}"}

        ref = str(claims.get("ref", ""))
        if ref not in policy.allowed_refs:
            return {"allowed": False, "reason": f"REF_NOT_ALLOWED:{ref}"}

        if policy.require_protected_ref and claims.get("ref_protected") != "true":
            return {"allowed": False, "reason": "UNPROTECTED_REF_DENIED"}

        env = str(claims.get("environment", ""))
        if policy.allowed_environments and env not in policy.allowed_environments:
            return {"allowed": False, "reason": f"ENVIRONMENT_NOT_ALLOWED:{env}"}

        wf_ref = str(claims.get("job_workflow_ref", ""))
        if wf_ref not in policy.allowed_job_workflow_refs:
            return {"allowed": False, "reason": f"WORKFLOW_REF_NOT_ALLOWED:{wf_ref}"}

        expected_sub = f"repo:{repo}:environment:{env}" if env else f"repo:{repo}:ref:{ref}"
        if claims.get("sub") != expected_sub:
            return {"allowed": False, "reason": "SUBJECT_CLAIM_MISMATCH"}

        if session_ttl_s <= 0 or session_ttl_s > 900:
            return {"allowed": False, "reason": "SESSION_TTL_OUT_OF_BOUNDS"}

        # Record jti as consumed (one-time exchange)
        self._seen_jti.add(jti)
        session_id = hashlib.sha256(f"{jti}:{requested_role}:{now_ts}".encode("utf-8")).hexdigest()[:24]
        cred_payload = {
            "session_id": session_id,
            "role": requested_role,
            "repo": repo,
            "ref": ref,
            "environment": env,
            "exp": now_ts + session_ttl_s,
        }
        cred_sig = hmac.new(
            self._sts_secret,
            json.dumps(cred_payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return {
            "allowed": True,
            "reason": "OIDC_EXCHANGE_SUCCEEDED",
            "credentials": {"payload": cred_payload, "mac": cred_sig},
        }

    def revoke_session(self, session_id: str) -> None:
        self._revoked_sessions.add(session_id)

    def verify_session_credentials(self, credentials: dict[str, Any], now_ts: int) -> dict[str, Any]:
        payload = credentials.get("payload")
        mac = credentials.get("mac", "")
        if not isinstance(payload, dict) or not isinstance(mac, str):
            return {"valid": False, "reason": "MALFORMED_CREDENTIALS"}
        expected = hmac.new(
            self._sts_secret,
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(mac, expected):
            return {"valid": False, "reason": "INVALID_CREDENTIAL_MAC"}
        sid = str(payload.get("session_id", ""))
        if sid in self._revoked_sessions:
            return {"valid": False, "reason": "SESSION_REVOKED"}
        if int(payload.get("exp", 0)) < now_ts:
            return {"valid": False, "reason": "SESSION_EXPIRED"}
        return {"valid": True, "reason": "ACTIVE", "role": payload.get("role")}


class RunnerEgressFirewall:
    def __init__(self, allowed_hosts: set[str], allowed_ports: set[int] | None = None) -> None:
        self.allowed_hosts = {h.lower().strip(".") for h in allowed_hosts}
        self.allowed_ports = set(allowed_ports or {443})

    def evaluate_egress(self, host: str, port: int, runner_ephemeral: bool) -> dict[str, Any]:
        if not runner_ephemeral:
            return {"allowed": False, "reason": "PERSISTENT_RUNNER_DENIED"}
        if port not in self.allowed_ports:
            return {"allowed": False, "reason": f"PORT_DENIED:{port}"}
        h = host.lower().strip(".")
        if not h:
            return {"allowed": False, "reason": "EMPTY_HOST"}
        if h in {"169.254.169.254", "metadata.google.internal", "localhost"}:
            return {"allowed": False, "reason": "METADATA_OR_LOCALHOST_DENIED"}
        try:
            ip = ipaddress.ip_address(h)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return {"allowed": False, "reason": f"PRIVATE_IP_DENIED:{ip}"}
            return {"allowed": False, "reason": "RAW_IP_EGRESS_DENIED"}
        except ValueError:
            pass
        if h in self.allowed_hosts or any(h.endswith("." + dom) for dom in self.allowed_hosts):
            return {"allowed": True, "reason": "EGRESS_ALLOWLISTED"}
        return {"allowed": False, "reason": f"EGRESS_DOMAIN_BLOCKED:{h}"}
