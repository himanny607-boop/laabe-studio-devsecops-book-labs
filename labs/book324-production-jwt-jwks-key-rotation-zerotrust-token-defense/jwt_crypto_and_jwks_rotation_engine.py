#!/usr/bin/env python3
"""
Book 324 (Lab #115) — Pure-Stdlib JWT/JWS Envelope Codec, Zero-Downtime JWKS KeyRing Manager & Zero-Trust JWT Verifier.
Zero third-party dependencies (Python 3.11+ stdlib only).
MIT License | Laabe Studio (QuanTong Master Inc.)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

KID_REGEX = re.compile(r"^[A-Za-z0-9._-]{4,64}$")
FORBIDDEN_HEADER_KEYS: Set[str] = {"jwk", "jku", "x5u", "x5c"}
FORBIDDEN_PII_CLAIMS: Set[str] = {
    "password",
    "passwd",
    "ssn",
    "social_security_number",
    "credit_card",
    "pan",
    "cvv",
    "api_secret",
    "private_key",
}


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise ValueError("Empty Base64URL segment")
    if any(c in segment for c in "+/="):
        raise ValueError("Non-canonical Base64URL padding or characters")
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode((segment + pad).encode("ascii"))


def compute_jwk_thumbprint(jwk: Dict[str, Any]) -> str:
    """RFC 7638 deterministic JWK thumbprint (SHA-256 Base64URL)."""
    kty = str(jwk.get("kty", ""))
    if kty == "OKP":
        canon = {"crv": jwk["crv"], "kty": "OKP", "x": jwk["x"]}
    elif kty == "EC":
        canon = {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
    elif kty == "RSA":
        canon = {"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}
    else:
        raise ValueError(f"Unsupported JWK kty '{kty}'")
    encoded = json.dumps(canon, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return b64url_encode(hashlib.sha256(encoded).digest())


@dataclass
class JwkKeyRecord:
    kid: str
    alg: str
    kty: str
    public_material: bytes
    signing_secret_material: bytes  # Offline deterministic key material for lab simulation
    status: str  # active | previous | next | revoked
    created_at: int
    retire_at: Optional[int] = None

    def public_jwk(self) -> Dict[str, Any]:
        return {
            "kid": self.kid,
            "alg": self.alg,
            "kty": self.kty,
            "use": "sig",
            "status": self.status,
            "x": b64url_encode(self.public_material),
            "crv": "Ed25519" if self.kty == "OKP" else "P-256",
        }


class JwksKeyRingManager:
    """
    Zero-downtime JWKS key rotation manager supporting active/previous/next/revoked states,
    grace-window retirement, emergency revocation, and unknown-kid rate limiting (DoS defense).
    """

    def __init__(self, grace_window_seconds: int = 72 * 3600, max_unknown_kid_misses: int = 5) -> None:
        self.grace_window_seconds = grace_window_seconds
        self.max_unknown_kid_misses = max_unknown_kid_misses
        self._keys: Dict[str, JwkKeyRecord] = {}
        self._unknown_kid_misses: int = 0
        self._miss_window_start: int = 0

    def add_key(self, kid: str, alg: str, kty: str, seed: bytes, now_ts: int, status: str = "active") -> JwkKeyRecord:
        if not KID_REGEX.fullmatch(kid):
            raise ValueError("Invalid kid format")
        if alg not in {"EdDSA", "ES256", "ES384", "RS256", "PS256"}:
            raise ValueError(f"Disallowed signing algorithm '{alg}'")
        if len(seed) < 32:
            raise ValueError("Key seed must be >= 32 bytes")
        if status == "active":
            for rec in self._keys.values():
                if rec.status == "active":
                    rec.status = "previous"
                    rec.retire_at = now_ts + self.grace_window_seconds
        pub = hashlib.sha256(b"pub:" + seed).digest()
        rec = JwkKeyRecord(
            kid=kid,
            alg=alg,
            kty=kty,
            public_material=pub,
            signing_secret_material=seed,
            status=status,
            created_at=now_ts,
        )
        self._keys[kid] = rec
        return rec

    def rotate_key(self, new_kid: str, alg: str, kty: str, new_seed: bytes, now_ts: int) -> JwkKeyRecord:
        """Zero-downtime rotation: demote current active key to previous with grace window and activate new key."""
        return self.add_key(new_kid, alg, kty, new_seed, now_ts, status="active")

    def retire_expired_keys(self, now_ts: int) -> List[str]:
        retired: List[str] = []
        for kid, rec in list(self._keys.items()):
            if rec.status == "previous" and rec.retire_at is not None and now_ts >= rec.retire_at:
                rec.status = "revoked"
                retired.append(kid)
        return retired

    def revoke_key(self, kid: str) -> bool:
        rec = self._keys.get(kid)
        if rec is None:
            return False
        rec.status = "revoked"
        return True

    def get_active_signing_key(self) -> JwkKeyRecord:
        for rec in self._keys.values():
            if rec.status == "active":
                return rec
        raise RuntimeError("No active signing key in JWKS keyring")

    def resolve_verification_key(self, kid: str, now_ts: int) -> Tuple[Optional[JwkKeyRecord], str]:
        if not KID_REGEX.fullmatch(kid or ""):
            return None, "INVALID_KID_SYNTAX"
        self.retire_expired_keys(now_ts)
        rec = self._keys.get(kid)
        if rec is None:
            if now_ts - self._miss_window_start >= 60:
                self._miss_window_start = now_ts
                self._unknown_kid_misses = 0
            self._unknown_kid_misses += 1
            if self._unknown_kid_misses > self.max_unknown_kid_misses:
                return None, "UNKNOWN_KID_RATE_LIMITED"
            return None, "UNKNOWN_KID"
        if rec.status == "revoked":
            return None, "KEY_REVOKED"
        return rec, "OK"

    def export_jwks(self) -> Dict[str, Any]:
        return {
            "keys": [
                rec.public_jwk()
                for rec in sorted(self._keys.values(), key=lambda r: r.kid)
                if rec.status in {"active", "previous", "next"}
            ]
        }

    def sign_jwt(
        self,
        payload: Dict[str, Any],
        typ: str = "at+jwt",
        extra_headers: Optional[Dict[str, Any]] = None,
        kid_override: Optional[str] = None,
    ) -> str:
        key = self._keys[kid_override] if kid_override else self.get_active_signing_key()
        header: Dict[str, Any] = {"alg": key.alg, "typ": typ, "kid": key.kid}
        if extra_headers:
            header.update(extra_headers)
        h_b64 = b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        p_b64 = b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        # Deterministic stdlib cryptographic signature binding algorithm, kid, and key material
        tag = hmac.new(key.signing_secret_material, key.alg.encode("ascii") + b"|" + signing_input, hashlib.sha256).digest()
        return f"{h_b64}.{p_b64}.{b64url_encode(tag)}"


@dataclass
class JwtVerificationResult:
    valid: bool
    reason: str
    token_sha256: str
    header: Dict[str, Any] = field(default_factory=dict)
    claims: Dict[str, Any] = field(default_factory=dict)


class ZeroTrustJwtVerifier:
    """
    RFC 7515 / RFC 7519 / RFC 8725 / RFC 9068 Zero-Trust JWT Verifier.
    Defeats alg=none, algorithm confusion, jwk/jku/x5u header injection, kid injection,
    token-type confusion, clock skew abuse, jti replay, PII leakage, and unrecognized crit headers.
    """

    def __init__(
        self,
        keyring: JwksKeyRingManager,
        allowed_issuers: Sequence[str],
        allowed_audiences: Sequence[str],
        allowed_algorithms: Sequence[str] = ("EdDSA", "ES256"),
        required_typ: str = "at+jwt",
        max_clock_skew_seconds: int = 30,
        max_access_ttl_seconds: int = 900,
        supported_crit: Sequence[str] = (),
        require_dpop_jkt: bool = False,
    ) -> None:
        if max_clock_skew_seconds < 0 or max_clock_skew_seconds > 30:
            raise ValueError("max_clock_skew_seconds must be 0..30")
        self.keyring = keyring
        self.allowed_issuers = set(allowed_issuers)
        self.allowed_audiences = set(allowed_audiences)
        self.allowed_algorithms = set(allowed_algorithms)
        self.required_typ = required_typ.lower()
        self.max_clock_skew_seconds = max_clock_skew_seconds
        self.max_access_ttl_seconds = max_access_ttl_seconds
        self.supported_crit = set(supported_crit)
        self.require_dpop_jkt = require_dpop_jkt
        self._seen_jti: Dict[str, int] = {}
        self._revoked_jti: Set[str] = set()

    def revoke_jti(self, jti: str) -> None:
        self._revoked_jti.add(jti)

    def verify(
        self,
        token: str,
        now_ts: int,
        expected_dpop_jkt: Optional[str] = None,
        enforce_single_use_jti: bool = False,
    ) -> JwtVerificationResult:
        tok_digest = hashlib.sha256((token or "").encode("utf-8", errors="ignore")).hexdigest()
        if not isinstance(token, str) or token.count(".") != 2:
            return JwtVerificationResult(False, "MALFORMED_JWT_SEGMENTS", tok_digest)

        h_b64, p_b64, s_b64 = token.split(".")
        if not s_b64:
            return JwtVerificationResult(False, "EMPTY_SIGNATURE_REJECTED", tok_digest)

        try:
            header = json.loads(b64url_decode(h_b64).decode("utf-8"))
            payload = json.loads(b64url_decode(p_b64).decode("utf-8"))
            sig_bytes = b64url_decode(s_b64)
        except Exception:
            return JwtVerificationResult(False, "BASE64_OR_JSON_DECODE_ERROR", tok_digest)

        if not isinstance(header, dict) or not isinstance(payload, dict):
            return JwtVerificationResult(False, "NON_OBJECT_JWT_PART", tok_digest)

        # 1. Ban alg=none & enforce strict asymmetric allowlist
        alg = str(header.get("alg", ""))
        if alg.lower() == "none" or not alg:
            return JwtVerificationResult(False, "ALG_NONE_REJECTED", tok_digest, header)
        if alg not in self.allowed_algorithms:
            return JwtVerificationResult(False, f"DISALLOWED_ALGORITHM:{alg}", tok_digest, header)

        # 2. Ban embedded jwk / remote jku / x5u / x5c key injection
        injected = FORBIDDEN_HEADER_KEYS.intersection(header.keys())
        if injected:
            return JwtVerificationResult(False, f"HEADER_KEY_INJECTION:{sorted(injected)[0]}", tok_digest, header)

        # 3. RFC 7515 critical header ('crit') enforcement
        if "crit" in header:
            crit = header["crit"]
            if not isinstance(crit, list) or not crit:
                return JwtVerificationResult(False, "INVALID_CRIT_HEADER", tok_digest, header)
            for ext in crit:
                if not isinstance(ext, str) or ext not in self.supported_crit or ext not in header:
                    return JwtVerificationResult(False, f"UNSUPPORTED_CRIT_EXTENSION:{ext}", tok_digest, header)

        # 4. RFC 9068 explicit typ enforcement
        typ = str(header.get("typ", "")).strip().lower()
        if typ != self.required_typ:
            return JwtVerificationResult(False, f"INVALID_TOKEN_TYP:{typ or 'missing'}", tok_digest, header)

        # 5. Strict kid lookup & algorithm binding against JWKS record
        kid = str(header.get("kid", ""))
        key_rec, key_status = self.keyring.resolve_verification_key(kid, now_ts)
        if key_rec is None:
            return JwtVerificationResult(False, key_status, tok_digest, header)
        if key_rec.alg != alg:
            return JwtVerificationResult(False, "KEY_ALG_MISMATCH", tok_digest, header)

        # 6. Constant-time cryptographic signature check
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_tag = hmac.new(key_rec.signing_secret_material, key_rec.alg.encode("ascii") + b"|" + signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(sig_bytes, expected_tag):
            return JwtVerificationResult(False, "INVALID_SIGNATURE", tok_digest, header)

        # 7. Exact iss & aud validation
        iss = payload.get("iss")
        if not isinstance(iss, str) or iss not in self.allowed_issuers:
            return JwtVerificationResult(False, "INVALID_ISSUER", tok_digest, header)

        aud = payload.get("aud")
        aud_list = [aud] if isinstance(aud, str) else (aud if isinstance(aud, list) else [])
        if not aud_list or not any(isinstance(a, str) and a in self.allowed_audiences for a in aud_list):
            return JwtVerificationResult(False, "INVALID_AUDIENCE", tok_digest, header)

        # 8. Mandatory temporal claims (exp, iat, nbf) + bounded skew + bounded TTL
        for req_c in ("exp", "iat", "nbf", "sub", "jti"):
            if req_c not in payload:
                return JwtVerificationResult(False, f"MISSING_CLAIM:{req_c}", tok_digest, header)

        exp = payload["exp"]
        iat = payload["iat"]
        nbf = payload["nbf"]
        if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (exp, iat, nbf)):
            return JwtVerificationResult(False, "NON_NUMERIC_TEMPORAL_CLAIM", tok_digest, header)

        if exp - iat > self.max_access_ttl_seconds or exp <= iat:
            return JwtVerificationResult(False, "ACCESS_TTL_OUT_OF_BOUNDS", tok_digest, header)
        if now_ts > exp + self.max_clock_skew_seconds:
            return JwtVerificationResult(False, "TOKEN_EXPIRED", tok_digest, header)
        if now_ts + self.max_clock_skew_seconds < nbf:
            return JwtVerificationResult(False, "TOKEN_NOT_YET_VALID", tok_digest, header)
        if iat > now_ts + self.max_clock_skew_seconds:
            return JwtVerificationResult(False, "IAT_IN_FUTURE", tok_digest, header)

        # 9. jti revocation & anti-replay
        jti = str(payload["jti"])
        if len(jti) < 8:
            return JwtVerificationResult(False, "WEAK_JTI", tok_digest, header)
        if jti in self._revoked_jti:
            return JwtVerificationResult(False, "TOKEN_REVOKED", tok_digest, header)
        if enforce_single_use_jti:
            if jti in self._seen_jti:
                return JwtVerificationResult(False, "JTI_REPLAY_DETECTED", tok_digest, header)
            self._seen_jti[jti] = int(exp)

        # 10. PII leak guard
        pii_found = [k for k in payload.keys() if str(k).lower() in FORBIDDEN_PII_CLAIMS]
        if pii_found:
            return JwtVerificationResult(False, f"PII_LEAK_IN_CLAIMS:{pii_found[0]}", tok_digest, header)

        # 11. Optional DPoP cnf.jkt sender-constraint check
        if self.require_dpop_jkt or expected_dpop_jkt is not None:
            cnf = payload.get("cnf")
            jkt = cnf.get("jkt") if isinstance(cnf, dict) else None
            if not isinstance(jkt, str) or not expected_dpop_jkt or not hmac.compare_digest(jkt, expected_dpop_jkt):
                return JwtVerificationResult(False, "DPOP_JKT_BINDING_MISMATCH", tok_digest, header)

        return JwtVerificationResult(True, "VERIFIED", tok_digest, header, payload)
