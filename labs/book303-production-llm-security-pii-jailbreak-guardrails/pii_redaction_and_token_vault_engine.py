#!/usr/bin/env python3
"""
Book303 Companion Module 2 -- Deterministic PII Redaction, Ephemeral Token Vault,
Structured Payload Scrubber & System-Prompt Canary Exfiltration Detector.
Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RedactionHit:
    entity_type: str
    replacement: str
    start: int
    end: int
    digest_prefix: str


def luhn_is_valid(digits: str) -> bool:
    """Validate a payment card number string using the standard Luhn checksum."""
    clean = re.sub(r"[^0-9]", "", digits)
    if not (13 <= len(clean) <= 19):
        return False
    if len(set(clean)) == 1:
        return False
    total = 0
    reverse = clean[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


class EphemeralTokenVault:
    """Tenant- and session-scoped deterministic HMAC-SHA256 PII token vault with TTL expiry."""

    def __init__(self, master_key: bytes, ttl_seconds: int = 900) -> None:
        if len(master_key) < 16:
            raise ValueError("master_key must be at least 16 bytes")
        if ttl_seconds <= 0 or ttl_seconds > 86400:
            raise ValueError("ttl_seconds must be within 1..86400")
        self._key = master_key
        self.ttl_seconds = ttl_seconds
        self._store: dict[tuple[str, str, str], tuple[str, int]] = {}

    def tokenize(self, tenant_id: str, session_id: str, entity_type: str, plaintext: str, now_ts: int) -> str:
        if not tenant_id or not session_id:
            raise ValueError("tenant_id and session_id are required")
        mac = hmac.new(
            self._key,
            f"{tenant_id}|{session_id}|{entity_type}|{plaintext}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:12].upper()
        token = f"<PII:{entity_type}:{mac}>"
        self._store[(tenant_id, session_id, token)] = (plaintext, now_ts + self.ttl_seconds)
        return token

    def rehydrate(
        self,
        tenant_id: str,
        session_id: str,
        text: str,
        now_ts: int,
        authorized_scopes: set[str] | None = None,
    ) -> dict[str, Any]:
        """Rehydrate tokens strictly within matching tenant/session and unexpired TTL."""
        scopes = authorized_scopes or set()
        if "pii:rehydrate" not in scopes:
            return {"allowed": False, "reason": "missing_pii_rehydrate_scope", "text": text, "restored_count": 0}
        restored = 0
        denied_or_expired = 0

        def _rep(match: re.Match[str]) -> str:
            nonlocal restored, denied_or_expired
            tok = match.group(0)
            entry = self._store.get((tenant_id, session_id, tok))
            if entry is None:
                denied_or_expired += 1
                return tok
            plain, exp = entry
            if now_ts > exp:
                denied_or_expired += 1
                return tok
            restored += 1
            return plain

        out = re.sub(r"<PII:[A-Z0-9_]+:[0-9A-F]{12}>", _rep, text)
        return {
            "allowed": True,
            "text": out,
            "restored_count": restored,
            "unresolved_count": denied_or_expired,
        }

    def purge_expired(self, now_ts: int) -> int:
        expired_keys = [k for k, (_, exp) in self._store.items() if now_ts > exp]
        for k in expired_keys:
            del self._store[k]
        return len(expired_keys)

    def active_entries(self) -> int:
        return len(self._store)


class DeterministicPIIRedactor:
    """High-precision deterministic PII and secret redactor with mask, pseudonym, and vault modes."""

    PATTERNS: list[tuple[str, re.Pattern[str]]] = [
        ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
        ("API_KEY", re.compile(r"\b(?:sk-(?:proj-|live-|ant-)?[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b")),
        ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b")),
        ("SSN", re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
        ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,26}\b")),
        ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
        ("PHONE", re.compile(r"(?<!\w)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)")),
        ("IPV4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ]

    def __init__(self, salt: bytes = b"laabe-pii-salt-2027", vault: EphemeralTokenVault | None = None) -> None:
        self._salt = salt
        self.vault = vault

    def _replace_value(
        self,
        entity_type: str,
        raw: str,
        mode: str,
        tenant_id: str,
        session_id: str,
        now_ts: int,
    ) -> str:
        if mode == "mask":
            return f"[REDACTED_{entity_type}]"
        if mode == "hash_pseudonym":
            h = hmac.new(self._salt, f"{tenant_id}|{entity_type}|{raw}".encode("utf-8"), hashlib.sha256).hexdigest()[:10]
            return f"{entity_type.lower()}_{h}"
        if mode == "vault_token":
            if self.vault is None:
                raise ValueError("vault_token mode requires an EphemeralTokenVault instance")
            return self.vault.tokenize(tenant_id, session_id, entity_type, raw, now_ts)
        raise ValueError(f"Unsupported redaction mode: {mode}")

    def redact(
        self,
        text: str,
        *,
        mode: str = "mask",
        tenant_id: str = "default-tenant",
        session_id: str = "default-session",
        now_ts: int = 1797200000,
    ) -> dict[str, Any]:
        candidates: list[tuple[int, int, str, str]] = []
        for etype, rx in self.PATTERNS:
            for m in rx.finditer(text):
                raw = m.group(0)
                if etype == "CREDIT_CARD" and not luhn_is_valid(raw):
                    continue
                candidates.append((m.start(), m.end(), etype, raw))

        # Resolve overlapping spans preferring earlier start, then longer match
        candidates.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        accepted: list[tuple[int, int, str, str]] = []
        last_end = -1
        for start, end, etype, raw in candidates:
            if start >= last_end:
                accepted.append((start, end, etype, raw))
                last_end = end

        pieces: list[str] = []
        hits: list[RedactionHit] = []
        counts: dict[str, int] = {}
        cursor = 0
        for start, end, etype, raw in accepted:
            pieces.append(text[cursor:start])
            rep = self._replace_value(etype, raw, mode, tenant_id, session_id, now_ts)
            pieces.append(rep)
            digest_prefix = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
            hits.append(RedactionHit(etype, rep, start, end, digest_prefix))
            counts[etype] = counts.get(etype, 0) + 1
            cursor = end
        pieces.append(text[cursor:])
        return {
            "redacted_text": "".join(pieces),
            "hit_count": len(hits),
            "entity_counts": counts,
            "hits": hits,
            "mode": mode,
        }


class StructuredPayloadScrubber:
    """Recursively scrub nested JSON/dict/list LLM requests and telemetry spans."""

    def __init__(self, redactor: DeterministicPIIRedactor) -> None:
        self.redactor = redactor

    def scrub(
        self,
        payload: Any,
        *,
        mode: str = "mask",
        tenant_id: str = "default-tenant",
        session_id: str = "default-session",
        now_ts: int = 1797200000,
    ) -> dict[str, Any]:
        total_hits = 0
        counts: dict[str, int] = {}

        def _walk(node: Any) -> Any:
            nonlocal total_hits
            if isinstance(node, str):
                res = self.redactor.redact(node, mode=mode, tenant_id=tenant_id, session_id=session_id, now_ts=now_ts)
                total_hits += res["hit_count"]
                for k, v in res["entity_counts"].items():
                    counts[k] = counts.get(k, 0) + v
                return res["redacted_text"]
            if isinstance(node, list):
                return [_walk(x) for x in node]
            if isinstance(node, dict):
                return {k: _walk(v) for k, v in node.items()}
            return node

        scrubbed = _walk(payload)
        return {"scrubbed_payload": scrubbed, "total_hits": total_hits, "entity_counts": counts}


class CanaryAndExfiltrationDetector:
    """Inject deterministic system-prompt canaries and detect direct or obfuscated leaks on output."""

    ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff]")

    def __init__(self, secret_key: bytes) -> None:
        if len(secret_key) < 16:
            raise ValueError("secret_key must be at least 16 bytes")
        self._key = secret_key

    def generate_canary(self, deployment_id: str, epoch: str = "2027Q1") -> str:
        tag = hmac.new(self._key, f"{deployment_id}|{epoch}".encode("utf-8"), hashlib.sha256).hexdigest()[:16].upper()
        return f"CNRY-{tag}"

    def _extract_decoded_views(self, text: str) -> list[tuple[str, str]]:
        views = [("raw", text)]
        stripped_zw = self.ZERO_WIDTH_RE.sub("", text)
        if stripped_zw != text:
            views.append(("zero_width_stripped", stripped_zw))
        collapsed = re.sub(r"[\s._-]+", "", stripped_zw)
        views.append(("collapsed", collapsed))
        views.append(("reversed", stripped_zw[::-1]))

        # Attempt Base64 segment decoding
        for b64 in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
            try:
                decoded = base64.b64decode(b64, validate=True).decode("utf-8", errors="ignore")
                if decoded:
                    views.append(("base64_decoded", decoded))
            except Exception:
                continue

        # Attempt Hex segment decoding
        for hx in re.findall(r"\b(?:[0-9a-fA-F]{2}){10,}\b", text):
            try:
                decoded = bytes.fromhex(hx).decode("utf-8", errors="ignore")
                if decoded:
                    views.append(("hex_decoded", decoded))
            except Exception:
                continue
        return views

    def inspect_output(self, output_text: str, canary: str, protected_fragments: list[str] | None = None) -> dict[str, Any]:
        views = self._extract_decoded_views(output_text)
        canary_compact = re.sub(r"[\s._-]+", "", canary)
        reasons: list[str] = []
        matched_channels: list[str] = []

        for channel, body in views:
            if canary in body or (channel == "collapsed" and canary_compact in body):
                reasons.append(f"canary_leak_via_{channel}")
                matched_channels.append(channel)
            for frag in protected_fragments or []:
                if len(frag) >= 12 and frag.lower() in body.lower():
                    reasons.append(f"system_fragment_leak_via_{channel}")
                    matched_channels.append(channel)

        leaked = len(reasons) > 0
        return {
            "leaked": leaked,
            "action": "BLOCK" if leaked else "ALLOW",
            "reasons": sorted(set(reasons)),
            "channels": sorted(set(matched_channels)),
        }
