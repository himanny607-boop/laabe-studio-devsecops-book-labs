#!/usr/bin/env python3
"""
Book 324 (Lab #115) — OAuth 2.1 Refresh Token Rotation Family Store, RFC 9449 DPoP Proof Validator & HMAC Token Audit Ledger.
Zero third-party dependencies (Python 3.11+ stdlib only).
MIT License | Laabe Studio (QuanTong Master Inc.)
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from jwt_crypto_and_jwks_rotation_engine import b64url_decode, b64url_encode, compute_jwk_thumbprint


@dataclass
class RefreshTokenRecord:
    token_hash: str
    family_id: str
    subject: str
    generation: int
    issued_at: int
    expires_at: int
    consumed: bool = False


class RefreshTokenFamilyStore:
    """
    OAuth 2.1 Refresh Token Rotation store with family-level reuse detection.
    If an already-consumed refresh token is replayed, the entire token family is immediately
    revoked to contain session theft.
    """

    def __init__(self, max_ttl_seconds: int = 14 * 86400) -> None:
        if max_ttl_seconds <= 0 or max_ttl_seconds > 30 * 86400:
            raise ValueError("max_ttl_seconds must be within 1s..30d")
        self.max_ttl_seconds = max_ttl_seconds
        self._records: Dict[str, RefreshTokenRecord] = {}
        self._revoked_families: Set[str] = set()
        self._counter: int = 0

    def _hash(self, raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    def issue_family(self, subject: str, now_ts: int, ttl_seconds: Optional[int] = None) -> Tuple[str, str]:
        ttl = ttl_seconds if ttl_seconds is not None else self.max_ttl_seconds
        if ttl <= 0 or ttl > self.max_ttl_seconds:
            raise ValueError("ttl_seconds out of bounds")
        self._counter += 1
        family_id = f"fam_{self._counter:06d}_{hashlib.sha256(f'{subject}:{now_ts}:{self._counter}'.encode()).hexdigest()[:12]}"
        raw_token = f"rt_{family_id}_g1_{hashlib.sha256(f'tok:{family_id}:1:{now_ts}'.encode()).hexdigest()[:24]}"
        th = self._hash(raw_token)
        self._records[th] = RefreshTokenRecord(
            token_hash=th,
            family_id=family_id,
            subject=subject,
            generation=1,
            issued_at=now_ts,
            expires_at=now_ts + ttl,
            consumed=False,
        )
        return family_id, raw_token

    def rotate(self, raw_token: str, now_ts: int, ttl_seconds: Optional[int] = None) -> Tuple[bool, str, Optional[str]]:
        th = self._hash(raw_token or "")
        rec = self._records.get(th)
        if rec is None:
            return False, "UNKNOWN_REFRESH_TOKEN", None
        if rec.family_id in self._revoked_families:
            return False, "FAMILY_REVOKED", None
        if rec.consumed:
            # Theft / replay detected: revoke ENTIRE token family immediately!
            self._revoked_families.add(rec.family_id)
            return False, "REUSE_DETECTED_FAMILY_REVOKED", None
        if now_ts >= rec.expires_at:
            return False, "REFRESH_TOKEN_EXPIRED", None

        rec.consumed = True
        next_gen = rec.generation + 1
        ttl = ttl_seconds if ttl_seconds is not None else self.max_ttl_seconds
        if ttl <= 0 or ttl > self.max_ttl_seconds:
            ttl = self.max_ttl_seconds
        new_raw = f"rt_{rec.family_id}_g{next_gen}_{hashlib.sha256(f'tok:{rec.family_id}:{next_gen}:{now_ts}'.encode()).hexdigest()[:24]}"
        new_hash = self._hash(new_raw)
        self._records[new_hash] = RefreshTokenRecord(
            token_hash=new_hash,
            family_id=rec.family_id,
            subject=rec.subject,
            generation=next_gen,
            issued_at=now_ts,
            expires_at=min(rec.expires_at, now_ts + ttl),
            consumed=False,
        )
        return True, "ROTATED", new_raw

    def is_family_revoked(self, family_id: str) -> bool:
        return family_id in self._revoked_families

    def revoke_family(self, family_id: str) -> None:
        self._revoked_families.add(family_id)


class DpopProofValidator:
    """
    RFC 9449 DPoP (Demonstrating Proof-of-Possession) proof validator.
    Verifies typ=dpop+jwt, embedded public JWK thumbprint (jkt), htm method match,
    normalized htu URI match, iat freshness, ath access-token SHA-256 binding, and jti anti-replay.
    """

    def __init__(self, max_age_seconds: int = 60, max_future_skew: int = 15) -> None:
        self.max_age_seconds = max_age_seconds
        self.max_future_skew = max_future_skew
        self._seen_jti: Set[str] = set()

    @staticmethod
    def normalize_htu(uri: str) -> str:
        parts = urlsplit(uri.strip())
        return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path}"

    @staticmethod
    def access_token_hash(access_token: str) -> str:
        return b64url_encode(hashlib.sha256(access_token.encode("ascii")).digest())

    @staticmethod
    def create_proof(
        jwk: Dict[str, Any],
        private_seed: bytes,
        htm: str,
        htu: str,
        iat: int,
        jti: str,
        access_token: Optional[str] = None,
        alg: str = "EdDSA",
    ) -> str:
        header = {"typ": "dpop+jwt", "alg": alg, "jwk": jwk}
        payload: Dict[str, Any] = {"htm": htm.upper(), "htu": htu, "iat": iat, "jti": jti}
        if access_token is not None:
            payload["ath"] = DpopProofValidator.access_token_hash(access_token)
        h_b64 = b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        p_b64 = b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        sig = hmac.new(private_seed, f"{alg}|{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256).digest()
        return f"{h_b64}.{p_b64}.{b64url_encode(sig)}"

    def validate(
        self,
        proof_jwt: str,
        expected_htm: str,
        expected_htu: str,
        now_ts: int,
        expected_private_seed: bytes,
        access_token: Optional[str] = None,
    ) -> Tuple[bool, str, Optional[str]]:
        if not isinstance(proof_jwt, str) or proof_jwt.count(".") != 2:
            return False, "MALFORMED_DPOP_PROOF", None
        h_b64, p_b64, s_b64 = proof_jwt.split(".")
        try:
            header = json.loads(b64url_decode(h_b64).decode("utf-8"))
            payload = json.loads(b64url_decode(p_b64).decode("utf-8"))
            sig = b64url_decode(s_b64)
        except Exception:
            return False, "DPOP_DECODE_ERROR", None

        if str(header.get("typ", "")).lower() != "dpop+jwt":
            return False, "INVALID_DPOP_TYP", None
        alg = str(header.get("alg", ""))
        if alg not in {"EdDSA", "ES256", "PS256"}:
            return False, "INVALID_DPOP_ALG", None
        jwk = header.get("jwk")
        if not isinstance(jwk, dict) or "d" in jwk:
            # Must contain public JWK only, never private key parameter 'd'
            return False, "INVALID_OR_PRIVATE_DPOP_JWK", None

        expected_sig = hmac.new(expected_private_seed, f"{alg}|{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected_sig):
            return False, "INVALID_DPOP_SIGNATURE", None

        if str(payload.get("htm", "")).upper() != expected_htm.upper():
            return False, "DPOP_HTM_MISMATCH", None
        if self.normalize_htu(str(payload.get("htu", ""))) != self.normalize_htu(expected_htu):
            return False, "DPOP_HTU_MISMATCH", None

        iat = payload.get("iat")
        if not isinstance(iat, int) or isinstance(iat, bool):
            return False, "INVALID_DPOP_IAT", None
        if now_ts - iat > self.max_age_seconds:
            return False, "DPOP_PROOF_EXPIRED", None
        if iat > now_ts + self.max_future_skew:
            return False, "DPOP_PROOF_IN_FUTURE", None

        jti = str(payload.get("jti", ""))
        if len(jti) < 8:
            return False, "WEAK_DPOP_JTI", None
        if jti in self._seen_jti:
            return False, "DPOP_JTI_REPLAY", None

        if access_token is not None:
            expected_ath = self.access_token_hash(access_token)
            if not hmac.compare_digest(str(payload.get("ath", "")), expected_ath):
                return False, "DPOP_ATH_MISMATCH", None

        try:
            jkt = compute_jwk_thumbprint(jwk)
        except Exception:
            return False, "DPOP_THUMBPRINT_ERROR", None

        self._seen_jti.add(jti)
        return True, "DPOP_VALID", jkt


class TokenSecurityAuditLedger:
    """
    Append-only HMAC-SHA256 hash-chained token verification ledger.
    Enforces zero raw-JWT logging by hashing token identifiers before persistence.
    """

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 32:
            raise ValueError("hmac_key must be >= 32 bytes")
        self._key = hmac_key
        self.entries: List[Dict[str, Any]] = []

    @staticmethod
    def safe_token_digest(raw_or_hash: str) -> str:
        # Never store raw JWTs (3 dot-separated segments)
        if raw_or_hash.count(".") == 2:
            return hashlib.sha256(raw_or_hash.encode("utf-8")).hexdigest()
        return raw_or_hash

    def record(
        self,
        event: str,
        decision: str,
        reason: str,
        token_ref: str,
        kid: str,
        ts: int,
    ) -> Dict[str, Any]:
        prev_hmac = self.entries[-1]["entry_hmac"] if self.entries else "0" * 64
        payload = {
            "seq": len(self.entries) + 1,
            "ts": ts,
            "event": event,
            "decision": decision,
            "reason": reason,
            "token_sha256": self.safe_token_digest(token_ref),
            "kid": kid,
            "prev_hmac": prev_hmac,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        rec = dict(payload)
        rec["entry_hmac"] = sig
        self.entries.append(rec)
        return rec

    def verify_chain(self) -> Tuple[bool, str]:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self.entries, start=1):
            if rec.get("seq") != idx:
                return False, f"SEQ_MISMATCH_AT_{idx}"
            if rec.get("prev_hmac") != expected_prev:
                return False, f"PREV_HMAC_BROKEN_AT_{idx}"
            if str(rec.get("token_sha256", "")).count(".") == 2:
                return False, f"RAW_JWT_LEAKED_AT_{idx}"
            stored = str(rec.get("entry_hmac", ""))
            body = {k: v for k, v in rec.items() if k != "entry_hmac"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calc = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(stored, calc):
                return False, f"HMAC_TAMPER_AT_{idx}"
            expected_prev = stored
        return True, f"VERIFIED_{len(self.entries)}_ENTRIES"
