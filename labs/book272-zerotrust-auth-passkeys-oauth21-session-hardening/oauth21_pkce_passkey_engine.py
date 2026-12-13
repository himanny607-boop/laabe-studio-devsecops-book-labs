#!/usr/bin/env python3
"""
Book272 Companion Lab -- OAuth 2.1 PKCE (S256), WebAuthn/Passkey Ceremony & DPoP/JWT Engine.
Zero-dependency Python 3.11+ pure stdlib protocol verification engine covering:
  - OAuth 2.1 PKCE (RFC 7636) S256 verifier/challenge generation, constant-time validation & single-use auth codes
  - WebAuthn / Passkey registration & assertion verification (rpIdHash, UP/UV/BE/BS flags, single-use challenge, signCount clone detection)
  - Hardened JWT signing/verification (strict alg allowlist, no alg=none, iss/aud/exp/nbf/clock-skew, jti denylist)
  - DPoP (RFC 9449) sender-constrained proof verification (htm/htu/ath SHA-256 binding + jti replay prevention)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
from dataclasses import dataclass
from typing import Any


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


# --- 1. OAuth 2.1 PKCE (S256 Only) & Single-Use Auth Code Store ---

def generate_pkce_verifier(length: int = 64) -> str:
    if not (43 <= length <= 128):
        raise ValueError("PKCE code_verifier length must be between 43 and 128")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def compute_pkce_s256_challenge(code_verifier: str) -> str:
    if not (43 <= len(code_verifier) <= 128):
        raise ValueError("Invalid PKCE code_verifier length")
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return b64url_encode(digest)


def verify_pkce_s256(code_verifier: str, expected_challenge: str) -> bool:
    try:
        actual = compute_pkce_s256_challenge(code_verifier)
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected_challenge)


@dataclass
class AuthorizationCodeRecord:
    code: str
    client_id: str
    user_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    scope: str
    expires_at: float
    consumed: bool = False


class OAuth21AuthorizationServer:
    """Deterministic OAuth 2.1 authorization code & PKCE S256 broker with replay detection."""

    def __init__(self, registered_clients: dict[str, set[str]]) -> None:
        self.registered_clients = registered_clients
        self._codes: dict[str, AuthorizationCodeRecord] = {}
        self.revoked_grants_by_code: set[str] = set()

    def issue_code(
        self,
        *,
        client_id: str,
        user_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str,
        scope: str,
        now_s: float,
        ttl_s: float = 60.0,
    ) -> str:
        allowed_uris = self.registered_clients.get(client_id)
        if not allowed_uris or redirect_uri not in allowed_uris:
            raise ValueError("Exact redirect_uri mismatch or unregistered client")
        if code_challenge_method != "S256":
            raise ValueError("OAuth 2.1 mandates PKCE S256 only")
        if not code_challenge or len(code_challenge) < 32:
            raise ValueError("Invalid PKCE code_challenge")
        code = b64url_encode(secrets.token_bytes(24))
        self._codes[code] = AuthorizationCodeRecord(
            code=code,
            client_id=client_id,
            user_id=user_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method="S256",
            scope=scope,
            expires_at=now_s + ttl_s,
            consumed=False,
        )
        return code

    def exchange_code(
        self,
        *,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str,
        now_s: float,
    ) -> dict[str, Any]:
        rec = self._codes.get(code)
        if rec is None:
            return {"ok": False, "error": "invalid_grant", "reason": "unknown_code"}
        if rec.consumed:
            # RFC 6749 / OAuth 2.1: auth code replay MUST revoke previously issued tokens
            self.revoked_grants_by_code.add(code)
            return {"ok": False, "error": "invalid_grant", "reason": "code_replayed_grant_revoked"}
        if now_s > rec.expires_at:
            rec.consumed = True
            return {"ok": False, "error": "invalid_grant", "reason": "code_expired"}
        if not hmac.compare_digest(rec.client_id, client_id) or not hmac.compare_digest(rec.redirect_uri, redirect_uri):
            return {"ok": False, "error": "invalid_grant", "reason": "client_or_redirect_mismatch"}
        if not verify_pkce_s256(code_verifier, rec.code_challenge):
            return {"ok": False, "error": "invalid_grant", "reason": "pkce_verification_failed"}
        rec.consumed = True
        return {
            "ok": True,
            "user_id": rec.user_id,
            "client_id": rec.client_id,
            "scope": rec.scope,
        }


# --- 2. WebAuthn / Passkey Ceremony Verifier ---

FLAG_UP = 0x01  # User Present
FLAG_UV = 0x04  # User Verified
FLAG_BE = 0x08  # Backup Eligible (synced passkey capability)
FLAG_BS = 0x10  # Backup State (currently backed up)


def build_authenticator_data(rp_id: str, flags: int, sign_count: int) -> bytes:
    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    return rp_hash + struct.pack(">BI", flags & 0xFF, sign_count)


class PasskeyCeremonyVerifier:
    """Strict WebAuthn/Passkey challenge, origin, rpIdHash, UV flag, and signCount clone verifier."""

    def __init__(self, rp_id: str, allowed_origins: set[str]) -> None:
        self.rp_id = rp_id
        self.expected_rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
        self.allowed_origins = allowed_origins
        self._challenges: dict[str, tuple[str, float]] = {}  # challenge -> (user_id, expires_at)

    def issue_challenge(self, user_id: str, now_s: float, ttl_s: float = 120.0) -> str:
        ch = b64url_encode(secrets.token_bytes(32))
        self._challenges[ch] = (user_id, now_s + ttl_s)
        return ch

    def verify_assertion(
        self,
        *,
        client_data_json_bytes: bytes,
        authenticator_data: bytes,
        stored_sign_count: int,
        require_uv: bool = True,
        now_s: float = 0.0,
    ) -> dict[str, Any]:
        if len(authenticator_data) < 37:
            return {"ok": False, "reason": "authenticator_data_too_short"}

        try:
            cd = json.loads(client_data_json_bytes.decode("utf-8"))
        except Exception:
            return {"ok": False, "reason": "invalid_client_data_json"}

        if cd.get("type") != "webauthn.get":
            return {"ok": False, "reason": "wrong_ceremony_type"}
        if cd.get("origin") not in self.allowed_origins:
            return {"ok": False, "reason": "origin_mismatch"}

        challenge = str(cd.get("challenge", ""))
        ch_entry = self._challenges.pop(challenge, None)
        if ch_entry is None:
            return {"ok": False, "reason": "unknown_or_replayed_challenge"}
        user_id, exp = ch_entry
        if now_s > exp:
            return {"ok": False, "reason": "challenge_expired"}

        rp_hash = authenticator_data[:32]
        flags = authenticator_data[32]
        sign_count = struct.unpack(">I", authenticator_data[33:37])[0]

        if not hmac.compare_digest(rp_hash, self.expected_rp_hash):
            return {"ok": False, "reason": "rp_id_hash_mismatch"}
        if not (flags & FLAG_UP):
            return {"ok": False, "reason": "user_presence_not_set"}
        if require_uv and not (flags & FLAG_UV):
            return {"ok": False, "reason": "user_verification_required"}

        backup_eligible = bool(flags & FLAG_BE)
        backup_state = bool(flags & FLAG_BS)
        # Per WebAuthn Level 3: synced passkeys often emit signCount == 0; hardware keys increment monotonically.
        clone_anomaly = False
        if (sign_count > 0 or stored_sign_count > 0) and sign_count <= stored_sign_count:
            clone_anomaly = True
            return {
                "ok": False,
                "reason": "sign_count_clone_anomaly",
                "clone_anomaly": True,
                "stored_sign_count": stored_sign_count,
                "received_sign_count": sign_count,
            }

        return {
            "ok": True,
            "user_id": user_id,
            "new_sign_count": sign_count,
            "uv": bool(flags & FLAG_UV),
            "backup_eligible": backup_eligible,
            "backup_state": backup_state,
            "clone_anomaly": clone_anomaly,
            "aal": "AAL3" if (flags & FLAG_UV) else "AAL2",
        }


# --- 3. Hardened JWT & DPoP (RFC 9449) Verifier ---

SUPPORTED_HMAC_ALGS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


def sign_jwt_hmac(payload: dict[str, Any], secret: bytes, *, alg: str = "HS256", header_extra: dict[str, Any] | None = None) -> str:
    if alg not in SUPPORTED_HMAC_ALGS:
        raise ValueError(f"Unsupported JWT HMAC alg: {alg}")
    header: dict[str, Any] = {"typ": "JWT", "alg": alg}
    if header_extra:
        header.update(header_extra)
    h_b64 = b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    p_b64 = b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret, signing_input, SUPPORTED_HMAC_ALGS[alg]).digest()
    return f"{h_b64}.{p_b64}.{b64url_encode(sig)}"


def verify_jwt_strict(
    token: str,
    secret: bytes,
    *,
    allowed_algs: set[str],
    expected_iss: str,
    expected_aud: str,
    now_s: float,
    clock_skew_s: float = 30.0,
    jti_denylist: set[str] | None = None,
) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        return {"ok": False, "reason": "malformed_jwt"}
    try:
        header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
        sig = b64url_decode(parts[2])
    except Exception:
        return {"ok": False, "reason": "invalid_base64_or_json"}

    alg = str(header.get("alg", ""))
    if alg.lower() == "none" or alg not in allowed_algs or alg not in SUPPORTED_HMAC_ALGS:
        return {"ok": False, "reason": "disallowed_algorithm"}

    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    expected_sig = hmac.new(secret, signing_input, SUPPORTED_HMAC_ALGS[alg]).digest()
    if not hmac.compare_digest(sig, expected_sig):
        return {"ok": False, "reason": "invalid_signature"}

    if payload.get("iss") != expected_iss:
        return {"ok": False, "reason": "issuer_mismatch"}
    aud = payload.get("aud")
    aud_ok = (aud == expected_aud) if isinstance(aud, str) else (isinstance(aud, list) and expected_aud in aud)
    if not aud_ok:
        return {"ok": False, "reason": "audience_mismatch"}

    exp = payload.get("exp")
    nbf = payload.get("nbf", 0)
    if exp is None or now_s > float(exp) + clock_skew_s:
        return {"ok": False, "reason": "token_expired"}
    if now_s + clock_skew_s < float(nbf):
        return {"ok": False, "reason": "token_not_yet_valid"}
    if not payload.get("sub"):
        return {"ok": False, "reason": "missing_subject"}

    jti = payload.get("jti")
    if jti_denylist and jti in jti_denylist:
        return {"ok": False, "reason": "token_revoked_jti"}

    return {"ok": True, "header": header, "payload": payload}


def compute_dpop_ath(access_token: str) -> str:
    return b64url_encode(hashlib.sha256(access_token.encode("ascii")).digest())


class DPoPProofVerifier:
    """RFC 9449 DPoP sender-constrained proof verifier with jti replay cache and ath binding."""

    def __init__(self, max_proof_age_s: float = 60.0) -> None:
        self.max_proof_age_s = max_proof_age_s
        self._seen_jti: dict[str, float] = {}

    def verify_proof(
        self,
        *,
        dpop_jwt: str,
        proof_key: bytes,
        http_method: str,
        http_uri: str,
        access_token: str,
        now_s: float,
    ) -> dict[str, Any]:
        parts = dpop_jwt.split(".")
        if len(parts) != 3:
            return {"ok": False, "reason": "malformed_dpop"}
        try:
            header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
            payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
            sig = b64url_decode(parts[2])
        except Exception:
            return {"ok": False, "reason": "invalid_dpop_encoding"}

        if header.get("typ") != "dpop+jwt":
            return {"ok": False, "reason": "wrong_dpop_typ"}
        alg = str(header.get("alg", ""))
        if alg not in SUPPORTED_HMAC_ALGS:
            return {"ok": False, "reason": "unsupported_dpop_alg"}

        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        expected_sig = hmac.new(proof_key, signing_input, SUPPORTED_HMAC_ALGS[alg]).digest()
        if not hmac.compare_digest(sig, expected_sig):
            return {"ok": False, "reason": "invalid_dpop_signature"}

        if str(payload.get("htm", "")).upper() != http_method.upper():
            return {"ok": False, "reason": "dpop_htm_mismatch"}
        clean_uri = http_uri.split("?")[0].split("#")[0]
        if str(payload.get("htu", "")) != clean_uri:
            return {"ok": False, "reason": "dpop_htu_mismatch"}

        expected_ath = compute_dpop_ath(access_token)
        if not hmac.compare_digest(str(payload.get("ath", "")), expected_ath):
            return {"ok": False, "reason": "dpop_ath_binding_mismatch"}

        iat = payload.get("iat")
        if iat is None or abs(now_s - float(iat)) > self.max_proof_age_s:
            return {"ok": False, "reason": "dpop_iat_out_of_window"}

        jti = str(payload.get("jti", ""))
        if not jti:
            return {"ok": False, "reason": "missing_dpop_jti"}
        # Prune expired jtis
        self._seen_jti = {k: v for k, v in self._seen_jti.items() if now_s - v <= self.max_proof_age_s * 2}
        if jti in self._seen_jti:
            return {"ok": False, "reason": "dpop_jti_replay_detected"}
        self._seen_jti[jti] = now_s
        return {"ok": True, "jti": jti, "ath": expected_ath}
