#!/usr/bin/env python3
"""
Book 316 (Lab #111) -- Origin Shield mTLS & HMAC-SHA256 Verifier, Edge SSRF & OpenAPI/GraphQL Schema Guard,
Edge Logpush PII Scrubber & Tamper-Evident HMAC-SHA256 Edge Security Audit Ledger.
Zero third-party dependencies (Python 3.11+ stdlib only). Companion to LS-202 ($24).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class OriginClientCert:
    subject_cn: str
    issuer_cn: str
    not_after_epoch: int
    revoked: bool = False


class OriginShieldMtlsAndHmacVerifier:
    """Blocks direct-to-origin bypasses by requiring both valid Edge mTLS cert and replay-safe HMAC-SHA256."""

    def __init__(
        self,
        hmac_secret: bytes,
        trusted_issuer_cn: str = "Cloudflare Origin Pull CA",
        allowed_subject_cns: set[str] | None = None,
        max_skew_sec: int = 300,
    ) -> None:
        if len(hmac_secret) < 16:
            raise ValueError("Origin HMAC secret must be >= 16 bytes")
        self._secret = hmac_secret
        self.trusted_issuer_cn = trusted_issuer_cn
        self.allowed_subject_cns = allowed_subject_cns or {"edge-gateway.laabe.internal"}
        self.max_skew_sec = max_skew_sec
        self._seen_nonces: dict[str, int] = {}

    def sign_edge_request(self, method: str, path: str, body: bytes, ts_epoch: int, nonce: str) -> str:
        body_hash = hashlib.sha256(body).hexdigest()
        msg = f"{method.upper()}\n{path}\n{ts_epoch}\n{nonce}\n{body_hash}".encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def verify_origin_request(
        self,
        cert: OriginClientCert | None,
        method: str,
        path: str,
        body: bytes,
        ts_epoch: int,
        nonce: str,
        signature: str,
        now_epoch: int,
    ) -> dict[str, Any]:
        if cert is None:
            return {"authorized": False, "reason": "direct_origin_bypass_no_mtls_cert"}
        if cert.revoked:
            return {"authorized": False, "reason": "mtls_cert_revoked"}
        if cert.issuer_cn != self.trusted_issuer_cn or cert.subject_cn not in self.allowed_subject_cns:
            return {"authorized": False, "reason": "mtls_identity_mismatch"}
        if now_epoch >= cert.not_after_epoch:
            return {"authorized": False, "reason": "mtls_cert_expired"}
        if abs(now_epoch - ts_epoch) > self.max_skew_sec:
            return {"authorized": False, "reason": "hmac_timestamp_out_of_window"}
        # Prune expired nonces and block replay
        self._seen_nonces = {k: v for k, v in self._seen_nonces.items() if now_epoch - v <= self.max_skew_sec}
        if nonce in self._seen_nonces:
            return {"authorized": False, "reason": "hmac_nonce_replay_detected"}
        expected = self.sign_edge_request(method, path, body, ts_epoch, nonce)
        if not hmac.compare_digest(expected, signature):
            return {"authorized": False, "reason": "hmac_signature_invalid"}
        self._seen_nonces[nonce] = now_epoch
        return {"authorized": True, "reason": "ok", "subject_cn": cert.subject_cn}


BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "fd00:ec2::254",
        "localhost",
    }
)


class EdgeSsrfAndApiSchemaGuard:
    """Blocks Worker fetch() SSRF to IMDS/RFC1918/loopback and validates JSON depth & GraphQL complexity."""

    def __init__(self, allowed_hosts: set[str], max_json_depth: int = 20, max_graphql_depth: int = 6) -> None:
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.max_json_depth = max_json_depth
        self.max_graphql_depth = max_graphql_depth

    def validate_outbound_url(self, url: str) -> dict[str, Any]:
        parsed = urllib.parse.urlparse(url.strip())
        if parsed.scheme not in ("https",):
            return {"allowed": False, "reason": f"disallowed_scheme:{parsed.scheme}"}
        host = (parsed.hostname or "").lower()
        if not host:
            return {"allowed": False, "reason": "missing_host"}
        if host in BLOCKED_METADATA_HOSTS or host.endswith(".internal") or host.endswith(".local"):
            return {"allowed": False, "reason": "blocked_metadata_or_internal_host"}
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return {"allowed": False, "reason": "blocked_private_or_link_local_ip"}
        except ValueError:
            pass
        if host not in self.allowed_hosts:
            return {"allowed": False, "reason": "host_not_in_allowlist"}
        return {"allowed": True, "host": host, "reason": "ok"}

    def validate_json_depth(self, payload: Any) -> dict[str, Any]:
        def _depth(obj: Any, cur: int = 0) -> int:
            if isinstance(obj, dict):
                return max((_depth(v, cur + 1) for v in obj.values()), default=cur + 1)
            if isinstance(obj, list):
                return max((_depth(v, cur + 1) for v in obj), default=cur + 1)
            return cur

        d = _depth(payload, 0)
        return {"valid": d <= self.max_json_depth, "depth": d, "limit": self.max_json_depth}

    def validate_graphql_query(self, query: str, max_aliases: int = 5) -> dict[str, Any]:
        if "__schema" in query or "__type" in query:
            return {"valid": False, "reason": "introspection_blocked_in_prod"}
        depth = 0
        max_seen = 0
        for ch in query:
            if ch == "{":
                depth += 1
                max_seen = max(max_seen, depth)
            elif ch == "}":
                depth -= 1
                if depth < 0:
                    return {"valid": False, "reason": "unbalanced_braces"}
        if depth != 0:
            return {"valid": False, "reason": "unbalanced_braces"}
        aliases = len(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\s*:\s*[A-Za-z_][A-Za-z0-9_]*", query))
        if max_seen > self.max_graphql_depth:
            return {"valid": False, "depth": max_seen, "reason": "graphql_depth_exceeded"}
        if aliases > max_aliases:
            return {"valid": False, "aliases": aliases, "reason": "graphql_alias_bomb_detected"}
        return {"valid": True, "depth": max_seen, "aliases": aliases, "reason": "ok"}


JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
PAN_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
API_KEY_RE = re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


class EdgeLogPiiScrubber:
    """Scrubs sensitive headers, JWTs, API keys, Luhn PANs, SSNs, and emails from Edge Logpush records."""

    SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "set-cookie", "x-api-key", "proxy-authorization"})

    @classmethod
    def scrub_text(cls, text: str) -> str:
        out = JWT_RE.sub("[REDACTED_JWT]", text)
        out = API_KEY_RE.sub("[REDACTED_API_KEY]", out)
        out = SSN_RE.sub("[REDACTED_SSN]", out)
        out = EMAIL_RE.sub("[REDACTED_EMAIL]", out)

        def _mask_pan(m: re.Match[str]) -> str:
            digits = re.sub(r"\D", "", m.group(0))
            return "[REDACTED_PAN]" if _luhn_valid(digits) else m.group(0)

        return PAN_RE.sub(_mask_pan, out)

    @classmethod
    def scrub_log_event(cls, event: dict[str, Any]) -> dict[str, Any]:
        cleaned: dict[str, Any] = {}
        for k, v in event.items():
            kl = k.lower()
            if kl in cls.SENSITIVE_HEADERS:
                cleaned[k] = "[REDACTED_HEADER]"
            elif isinstance(v, dict):
                cleaned[k] = cls.scrub_log_event(v)
            elif isinstance(v, str):
                cleaned[k] = cls.scrub_text(v)
            else:
                cleaned[k] = v
        return cleaned


class EdgeSecurityAuditLedger:
    """Tamper-evident HMAC-SHA256 hash-chained audit ledger for WAF blocks, bot challenges & origin verifications."""

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 16:
            raise ValueError("HMAC key must be >= 16 bytes")
        self._key = hmac_key
        self._entries: list[dict[str, Any]] = []

    def append(self, event_type: str, ray_id: str, action: str, details: dict[str, Any], ts_iso: str) -> dict[str, Any]:
        prev_hash = self._entries[-1]["entry_hash"] if self._entries else "0" * 64
        seq = len(self._entries) + 1
        body = {
            "seq": seq,
            "ts_iso": ts_iso,
            "event_type": event_type,
            "ray_id": ray_id,
            "action": action,
            "details": details,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry_hash = hashlib.sha256(canonical).hexdigest()
        sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        rec = {**body, "entry_hash": entry_hash, "hmac_sig": sig}
        self._entries.append(rec)
        return rec

    def entries(self) -> list[dict[str, Any]]:
        return [dict(e) for e in self._entries]

    def verify_chain(self, records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        items = self._entries if records is None else records
        expected_prev = "0" * 64
        for idx, rec in enumerate(items, 1):
            if rec.get("seq") != idx or rec.get("prev_hash") != expected_prev:
                return {"valid": False, "failed_seq": idx, "reason": "Broken sequence or prev_hash link"}
            body = {
                "seq": rec["seq"],
                "ts_iso": rec["ts_iso"],
                "event_type": rec["event_type"],
                "ray_id": rec["ray_id"],
                "action": rec["action"],
                "details": rec["details"],
                "prev_hash": rec["prev_hash"],
            }
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calc_hash = hashlib.sha256(canonical).hexdigest()
            calc_sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(calc_hash, str(rec.get("entry_hash", ""))):
                return {"valid": False, "failed_seq": idx, "reason": "SHA-256 entry_hash mismatch"}
            if not hmac.compare_digest(calc_sig, str(rec.get("hmac_sig", ""))):
                return {"valid": False, "failed_seq": idx, "reason": "HMAC-SHA256 signature mismatch"}
            expected_prev = calc_hash
        return {"valid": True, "entries_verified": len(items)}
