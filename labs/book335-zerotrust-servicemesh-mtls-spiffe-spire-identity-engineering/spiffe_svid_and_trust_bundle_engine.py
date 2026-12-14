#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Dependency SPIFFE ID, X.509-SVID, JWT-SVID & Trust-Bundle Federation Engine (Lab #120)
Pure Python 3.11+ standard library only. Zero external dependencies, zero network calls.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

TRUST_DOMAIN_RE = re.compile(r"^[a-z0-9._-]{1,255}$")
PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
ALLOWED_KEY_ALGS = {"ECDSA-P256", "ECDSA-P384", "ED25519", "RSA-2048", "RSA-3072", "RSA-4096"}
WEAK_KEY_ALGS = {"RSA-1024", "RSA-512", "DSA-1024", "MD5-RSA", "SHA1-RSA"}
ALLOWED_JWT_ALGS = {"ES256", "ES384", "EdDSA", "PS256", "RS256", "HS256"}


@dataclass(frozen=True)
class SpiffeId:
    trust_domain: str
    path: str

    @property
    def uri(self) -> str:
        return f"spiffe://{self.trust_domain}{self.path}"

    @property
    def namespace(self) -> Optional[str]:
        parts = [p for p in self.path.split("/") if p]
        if len(parts) >= 2 and parts[0] == "ns":
            return parts[1]
        return None

    @property
    def service_account(self) -> Optional[str]:
        parts = [p for p in self.path.split("/") if p]
        if len(parts) >= 4 and parts[0] == "ns" and parts[2] == "sa":
            return parts[3]
        return None


def parse_spiffe_id(uri: str) -> SpiffeId:
    """Strictly parse and validate a SPIFFE ID according to the SPIFFE specification."""
    if not isinstance(uri, str) or not uri:
        raise ValueError("SPIFFE ID must be a non-empty string")
    if len(uri) > 2048:
        raise ValueError("SPIFFE ID exceeds 2048-byte specification ceiling")
    if any(ch in uri for ch in ("?", "#", "@", "*", " ", "\t", "\n", "\r", "\\", "%")):
        raise ValueError(f"SPIFFE ID contains forbidden character: {uri!r}")
    if not uri.startswith("spiffe://"):
        raise ValueError(f"SPIFFE ID must use lowercase spiffe:// scheme: {uri!r}")
    rest = uri[len("spiffe://"):]
    if not rest:
        raise ValueError("SPIFFE ID missing trust domain")
    slash_idx = rest.find("/")
    if slash_idx == -1:
        trust_domain = rest
        path = ""
    else:
        trust_domain = rest[:slash_idx]
        path = rest[slash_idx:]
    if ":" in trust_domain:
        raise ValueError(f"SPIFFE trust domain must not include port: {trust_domain!r}")
    if not TRUST_DOMAIN_RE.fullmatch(trust_domain):
        raise ValueError(f"Invalid SPIFFE trust domain: {trust_domain!r}")
    if path:
        if path.endswith("/") or "//" in path:
            raise ValueError(f"SPIFFE workload path has empty or trailing segment: {path!r}")
        for seg in path.lstrip("/").split("/"):
            if seg in (".", "..") or not PATH_SEGMENT_RE.fullmatch(seg):
                raise ValueError(f"Invalid SPIFFE path segment {seg!r} in {uri!r}")
    return SpiffeId(trust_domain=trust_domain, path=path)


def is_valid_spiffe_id(uri: str, require_workload_path: bool = True) -> bool:
    try:
        sid = parse_spiffe_id(uri)
        if require_workload_path and not sid.path:
            return False
        return True
    except ValueError:
        return False


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(txt: str) -> bytes:
    pad = "=" * ((4 - len(txt) % 4) % 4)
    return base64.urlsafe_b64decode((txt + pad).encode("ascii"))


@dataclass(frozen=True)
class X509SvidEnvelope:
    spiffe_id: str
    trust_domain: str
    serial: str
    not_before: int
    not_after: int
    key_algorithm: str
    ca_key_id: str
    signature: str

    @property
    def ttl_seconds(self) -> int:
        return self.not_after - self.not_before

    def needs_rotation(self, now_ts: int, threshold_ratio: float = 0.5) -> bool:
        if now_ts >= self.not_after:
            return True
        elapsed = max(0, now_ts - self.not_before)
        return elapsed >= int(self.ttl_seconds * threshold_ratio)

    def canonical_payload(self) -> bytes:
        obj = {
            "ca_key_id": self.ca_key_id,
            "key_algorithm": self.key_algorithm,
            "not_after": self.not_after,
            "not_before": self.not_before,
            "serial": self.serial,
            "spiffe_id": self.spiffe_id,
            "trust_domain": self.trust_domain,
        }
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


class X509SvidIssuer:
    """Deterministic offline X.509-SVID issuer & verifier with dual-key CA rotation."""

    def __init__(
        self,
        trust_domain: str,
        active_key_id: str,
        active_secret: str,
        max_ttl_seconds: int = 3600,
    ) -> None:
        if not TRUST_DOMAIN_RE.fullmatch(trust_domain):
            raise ValueError(f"Invalid trust domain: {trust_domain!r}")
        self.trust_domain = trust_domain
        self.active_key_id = active_key_id
        self._keys: Dict[str, bytes] = {active_key_id: active_secret.encode("utf-8")}
        self.max_ttl_seconds = max_ttl_seconds
        self._revoked_serials: Set[str] = set()
        self._counter = 0

    def add_ca_key(self, key_id: str, secret: str, promote_active: bool = False) -> None:
        self._keys[key_id] = secret.encode("utf-8")
        if promote_active:
            self.active_key_id = key_id

    def retire_ca_key(self, key_id: str) -> None:
        if key_id == self.active_key_id:
            raise ValueError("Cannot retire the active signing CA key before promoting successor")
        self._keys.pop(key_id, None)

    def revoke_serial(self, serial: str) -> None:
        self._revoked_serials.add(serial)

    def issue(
        self,
        spiffe_id: str,
        now_ts: int,
        ttl_seconds: int = 3600,
        key_algorithm: str = "ECDSA-P256",
    ) -> X509SvidEnvelope:
        sid = parse_spiffe_id(spiffe_id)
        if not sid.path:
            raise ValueError("Workload X.509-SVID requires a non-empty workload path")
        if sid.trust_domain != self.trust_domain:
            raise ValueError(f"Cross-domain issuance forbidden: {sid.trust_domain} != {self.trust_domain}")
        if ttl_seconds <= 0 or ttl_seconds > self.max_ttl_seconds:
            raise ValueError(f"TTL {ttl_seconds}s violates issuer bounds (1..{self.max_ttl_seconds}s)")
        if key_algorithm not in ALLOWED_KEY_ALGS:
            raise ValueError(f"Disallowed key algorithm: {key_algorithm}")
        self._counter += 1
        serial = hashlib.sha256(f"{self.trust_domain}:{spiffe_id}:{now_ts}:{self._counter}".encode("utf-8")).hexdigest()[:24]
        draft = X509SvidEnvelope(
            spiffe_id=sid.uri,
            trust_domain=sid.trust_domain,
            serial=serial,
            not_before=now_ts,
            not_after=now_ts + ttl_seconds,
            key_algorithm=key_algorithm,
            ca_key_id=self.active_key_id,
            signature="",
        )
        sig = hmac.new(self._keys[self.active_key_id], draft.canonical_payload(), hashlib.sha256).hexdigest()
        return X509SvidEnvelope(
            spiffe_id=draft.spiffe_id,
            trust_domain=draft.trust_domain,
            serial=draft.serial,
            not_before=draft.not_before,
            not_after=draft.not_after,
            key_algorithm=draft.key_algorithm,
            ca_key_id=draft.ca_key_id,
            signature=sig,
        )

    def verify(
        self,
        svid: X509SvidEnvelope,
        now_ts: int,
        max_clock_skew_sec: int = 30,
        trusted_keys: Optional[Dict[str, bytes]] = None,
    ) -> Tuple[bool, str]:
        try:
            sid = parse_spiffe_id(svid.spiffe_id)
        except ValueError as exc:
            return False, f"INVALID_SPIFFE_ID:{exc}"
        if not sid.path:
            return False, "MISSING_WORKLOAD_PATH"
        if sid.trust_domain != svid.trust_domain:
            return False, "TRUST_DOMAIN_MISMATCH"
        if svid.key_algorithm not in ALLOWED_KEY_ALGS:
            return False, f"WEAK_KEY_ALG:{svid.key_algorithm}"
        if svid.serial in self._revoked_serials:
            return False, "REVOKED_SERIAL"
        if svid.not_after <= svid.not_before:
            return False, "INVALID_VALIDITY_WINDOW"
        if now_ts + max_clock_skew_sec < svid.not_before:
            return False, "NOT_YET_VALID"
        if now_ts - max_clock_skew_sec >= svid.not_after:
            return False, "EXPIRED"
        key_ring = trusted_keys if trusted_keys is not None else self._keys
        secret = key_ring.get(svid.ca_key_id)
        if secret is None:
            return False, f"UNKNOWN_CA_KEY:{svid.ca_key_id}"
        expected = hmac.new(secret, svid.canonical_payload(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, svid.signature):
            return False, "SIGNATURE_INVALID"
        return True, "OK"


class JwtSvidValidator:
    """Zero-dependency SPIFFE JWT-SVID minter & strict verifier with replay protection."""

    def __init__(
        self,
        trust_domain: str,
        signing_key: str,
        max_ttl_seconds: int = 300,
        max_clock_skew_sec: int = 30,
    ) -> None:
        if not TRUST_DOMAIN_RE.fullmatch(trust_domain):
            raise ValueError(f"Invalid trust domain: {trust_domain!r}")
        self.trust_domain = trust_domain
        self._key = signing_key.encode("utf-8")
        self.max_ttl_seconds = max_ttl_seconds
        self.max_clock_skew_sec = max_clock_skew_sec
        self._seen_jti: Dict[str, int] = {}

    def mint(
        self,
        sub_spiffe_id: str,
        audience: List[str],
        now_ts: int,
        ttl_seconds: int = 300,
        jti: Optional[str] = None,
        alg: str = "HS256",
    ) -> str:
        sid = parse_spiffe_id(sub_spiffe_id)
        if not sid.path:
            raise ValueError("JWT-SVID sub requires workload path")
        if sid.trust_domain != self.trust_domain:
            raise ValueError("JWT-SVID trust domain mismatch")
        if not audience or any(not a or a == "*" for a in audience):
            raise ValueError("JWT-SVID requires explicit non-wildcard audience")
        if ttl_seconds <= 0 or ttl_seconds > self.max_ttl_seconds:
            raise ValueError(f"JWT-SVID TTL {ttl_seconds}s exceeds ceiling {self.max_ttl_seconds}s")
        header = {"alg": alg, "typ": "JWT", "kid": f"{self.trust_domain}-jwt-k1"}
        token_jti = jti or hashlib.sha256(f"{sub_spiffe_id}:{now_ts}:{audience}".encode("utf-8")).hexdigest()[:20]
        payload = {
            "sub": sid.uri,
            "aud": list(audience),
            "iat": now_ts,
            "nbf": now_ts,
            "exp": now_ts + ttl_seconds,
            "jti": token_jti,
        }
        h_b64 = _b64url_encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        p_b64 = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = hmac.new(self._key, signing_input, hashlib.sha256).digest()
        return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"

    def verify(
        self,
        token: str,
        expected_audience: str,
        now_ts: int,
        enforce_replay_check: bool = True,
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        if not expected_audience or expected_audience == "*":
            return False, "INVALID_EXPECTED_AUDIENCE", None
        parts = token.split(".")
        if len(parts) != 3:
            return False, "MALFORMED_JWT", None
        h_b64, p_b64, s_b64 = parts
        try:
            header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        except Exception:
            return False, "DECODE_ERROR", None
        alg = str(header.get("alg", ""))
        if alg.lower() == "none" or alg not in ALLOWED_JWT_ALGS:
            return False, f"FORBIDDEN_ALG:{alg}", None
        expected_sig = _b64url_encode(hmac.new(self._key, f"{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(expected_sig, s_b64):
            return False, "SIGNATURE_INVALID", None
        sub = str(payload.get("sub", ""))
        if not is_valid_spiffe_id(sub, require_workload_path=True):
            return False, "INVALID_SUB_SPIFFE_ID", None
        aud_list = payload.get("aud", [])
        if isinstance(aud_list, str):
            aud_list = [aud_list]
        if not aud_list or "*" in aud_list or expected_audience not in aud_list:
            return False, "AUDIENCE_MISMATCH", None
        iat = int(payload.get("iat", 0))
        exp = int(payload.get("exp", 0))
        nbf = int(payload.get("nbf", iat))
        if exp <= iat or (exp - iat) > self.max_ttl_seconds:
            return False, "TTL_EXCEEDS_LIMIT", None
        if now_ts + self.max_clock_skew_sec < nbf:
            return False, "TOKEN_NOT_YET_VALID", None
        if now_ts - self.max_clock_skew_sec >= exp:
            return False, "TOKEN_EXPIRED", None
        jti = str(payload.get("jti", ""))
        if enforce_replay_check:
            if not jti:
                return False, "MISSING_JTI", None
            # Purge expired entries
            self._seen_jti = {k: v for k, v in self._seen_jti.items() if v > now_ts - self.max_clock_skew_sec}
            if jti in self._seen_jti:
                return False, "REPLAY_DETECTED", None
            self._seen_jti[jti] = exp
        return True, "OK", payload


@dataclass
class TrustBundle:
    trust_domain: str
    bundle_endpoint: str
    refresh_interval_sec: int
    keys: Dict[str, bytes] = field(default_factory=dict)
    last_refreshed_ts: int = 0
    version: int = 1


class TrustBundleFederationManager:
    """Manages SPIFFE trust bundles, dual-root rotation overlap, and federation allowlists."""

    def __init__(self, local_trust_domain: str, max_refresh_sec: int = 300) -> None:
        if not TRUST_DOMAIN_RE.fullmatch(local_trust_domain):
            raise ValueError(f"Invalid local trust domain: {local_trust_domain!r}")
        self.local_trust_domain = local_trust_domain
        self.max_refresh_sec = max_refresh_sec
        self.bundles: Dict[str, TrustBundle] = {}
        self.allowed_federated_domains: Set[str] = set()

    def register_bundle(
        self,
        trust_domain: str,
        bundle_endpoint: str,
        refresh_interval_sec: int,
        initial_keys: Dict[str, str],
        now_ts: int,
    ) -> TrustBundle:
        if not TRUST_DOMAIN_RE.fullmatch(trust_domain):
            raise ValueError(f"Invalid trust domain: {trust_domain!r}")
        if not bundle_endpoint.startswith("https://"):
            raise ValueError("SPIFFE bundle endpoint must use HTTPS")
        if refresh_interval_sec <= 0 or refresh_interval_sec > self.max_refresh_sec:
            raise ValueError(f"Refresh interval {refresh_interval_sec}s exceeds ceiling {self.max_refresh_sec}s")
        if not initial_keys:
            raise ValueError("Trust bundle must contain at least one verification key")
        tb = TrustBundle(
            trust_domain=trust_domain,
            bundle_endpoint=bundle_endpoint,
            refresh_interval_sec=refresh_interval_sec,
            keys={k: v.encode("utf-8") for k, v in initial_keys.items()},
            last_refreshed_ts=now_ts,
            version=1,
        )
        self.bundles[trust_domain] = tb
        if trust_domain != self.local_trust_domain:
            self.allowed_federated_domains.add(trust_domain)
        return tb

    def stage_dual_root_rotation(self, trust_domain: str, new_key_id: str, new_secret: str, now_ts: int) -> int:
        tb = self.bundles[trust_domain]
        tb.keys[new_key_id] = new_secret.encode("utf-8")
        tb.version += 1
        tb.last_refreshed_ts = now_ts
        return len(tb.keys)

    def complete_root_rotation(self, trust_domain: str, old_key_id: str, now_ts: int) -> int:
        tb = self.bundles[trust_domain]
        if len(tb.keys) < 2:
            raise ValueError("Cannot retire old key unless successor key is already staged in bundle")
        tb.keys.pop(old_key_id, None)
        tb.version += 1
        tb.last_refreshed_ts = now_ts
        return len(tb.keys)

    def is_bundle_fresh(self, trust_domain: str, now_ts: int) -> bool:
        tb = self.bundles.get(trust_domain)
        if tb is None:
            return False
        return (now_ts - tb.last_refreshed_ts) <= tb.refresh_interval_sec

    def verify_federated_svid(
        self,
        svid: X509SvidEnvelope,
        now_ts: int,
        max_clock_skew_sec: int = 30,
    ) -> Tuple[bool, str]:
        td = svid.trust_domain
        if td != self.local_trust_domain and td not in self.allowed_federated_domains:
            return False, f"UNTRUSTED_FEDERATION_DOMAIN:{td}"
        tb = self.bundles.get(td)
        if tb is None:
            return False, f"MISSING_TRUST_BUNDLE:{td}"
        if not self.is_bundle_fresh(td, now_ts):
            return False, f"STALE_TRUST_BUNDLE:{td}"
        verifier = X509SvidIssuer(td, next(iter(tb.keys)), "placeholder")
        return verifier.verify(svid, now_ts=now_ts, max_clock_skew_sec=max_clock_skew_sec, trusted_keys=tb.keys)
