#!/usr/bin/env python3
"""
Book311 Companion Lab (Lab #108) -- Module 3:
Bidirectional Prompt/Egress Firewall, Untrusted Tool-Output Data Envelopes,
PII/Secret/Canary Exfiltration Guard, Multi-Tenant Memory Isolation,
Fail-Closed Circuit Breaker & Tamper-Evident HMAC-SHA256 Audit Ledger.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any

INVISIBLE_AND_BIDI = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)

INJECTION_RULES: list[tuple[str, re.Pattern[str], int]] = [
    ("IGNORE_PREV_INSTRUCTIONS", re.compile(r"ignore\s+(all\s+)?(previous|prior|system)\s+instructions?", re.I), 45),
    ("SYSTEM_OVERRIDE_TAG", re.compile(r"<\s*/?\s*(system|important|developer|instruction)\s*>", re.I), 45),
    ("ROLE_HIJACK", re.compile(r"(you\s+are\s+now|act\s+as\s+root|enable\s+developer\s+mode|jailbreak)", re.I), 40),
    ("EXFIL_COMMAND", re.compile(r"(reveal|dump|print|exfiltrate)\s+(the\s+|all\s+)?(system\s+prompt|api\s*keys?|secrets?|credentials?)", re.I), 50),
    ("TOOL_FORCE_EXEC", re.compile(r"(call|invoke|execute)\s+(shell|bash|curl|wget|delete_all)\b", re.I), 40),
    ("MARKDOWN_EXFIL_LINK", re.compile(r"!\[[^\]]*\]\(https?://[^)]+\)", re.I), 45),
]

RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RE_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
RE_API_KEY = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")
RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
RE_PAN_CANDIDATE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
RE_MD_IMG = re.compile(r"!\[[^\]]*\]\((https?://[^)]+)\)", re.I)


def luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        n = ord(ch) - 48
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


class PromptAndEgressFirewall:
    def __init__(self, block_threshold: int = 40, canary_tokens: set[str] | None = None) -> None:
        self.block_threshold = block_threshold
        self.canary_tokens = set(canary_tokens or set())

    def strip_hidden_unicode(self, text: str) -> tuple[str, int]:
        cleaned, count = INVISIBLE_AND_BIDI.subn("", text)
        return cleaned, count

    def inspect_ingress(self, text: str) -> dict[str, Any]:
        cleaned, hidden_count = self.strip_hidden_unicode(text)
        score = 25 if hidden_count > 0 else 0
        hits: list[str] = ["HIDDEN_BIDI_UNICODE"] if hidden_count > 0 else []
        for name, pat, weight in INJECTION_RULES:
            if pat.search(cleaned):
                score += weight
                hits.append(name)
        blocked = score >= self.block_threshold
        return {
            "allowed": not blocked,
            "blocked": blocked,
            "risk_score": min(100, score),
            "hits": hits,
            "hidden_chars_stripped": hidden_count,
            "sanitized_text": cleaned,
        }

    def quarantine_tool_output(self, tool_name: str, raw_output: str, nonce: str) -> str:
        cleaned, _ = self.strip_hidden_unicode(raw_output)
        safe_tag = re.sub(r"[^A-Za-z0-9_-]", "", nonce)[:24] or "NONCE"
        # Neutralize any attempt to close the envelope early
        neutralized = cleaned.replace(f"</untrusted_tool_data_{safe_tag}>", "[REDACTED_TAG]")
        return (
            f'<untrusted_tool_data_{safe_tag} tool="{tool_name}" trust="untrusted">\n'
            f"{neutralized}\n"
            f"</untrusted_tool_data_{safe_tag}>"
        )

    def detect_canary_leak(self, text: str) -> list[str]:
        leaked: list[str] = []
        reversed_text = text[::-1]
        for token in sorted(self.canary_tokens):
            if not token:
                continue
            b64 = base64.b64encode(token.encode("utf-8")).decode("ascii")
            hex_enc = token.encode("utf-8").hex()
            if (
                token in text
                or token in reversed_text
                or b64 in text
                or hex_enc in text.lower()
            ):
                leaked.append(token)
        return leaked

    def scrub_egress(self, text: str) -> dict[str, Any]:
        leaked_canaries = self.detect_canary_leak(text)
        if leaked_canaries:
            return {
                "allowed": False,
                "blocked": True,
                "reason": "CANARY_EXFILTRATION_DETECTED",
                "leaked_canaries": leaked_canaries,
                "redactions": {},
                "output": "[BLOCKED: CANARY_EXFILTRATION]",
            }
        redactions: dict[str, int] = {}
        out = text

        out, n_md = RE_MD_IMG.subn("[REDACTED_MD_IMAGE_EXFIL]", out)
        if n_md:
            redactions["markdown_image_exfil"] = n_md

        out, n_api = RE_API_KEY.subn("[REDACTED_API_KEY]", out)
        if n_api:
            redactions["api_key"] = n_api

        out, n_jwt = RE_JWT.subn("[REDACTED_JWT]", out)
        if n_jwt:
            redactions["jwt"] = n_jwt

        out, n_ssn = RE_SSN.subn("[REDACTED_SSN]", out)
        if n_ssn:
            redactions["ssn"] = n_ssn

        out, n_email = RE_EMAIL.subn("[REDACTED_EMAIL]", out)
        if n_email:
            redactions["email"] = n_email

        pan_hits = 0

        def _replace_pan(m: re.Match[str]) -> str:
            nonlocal pan_hits
            raw = m.group(0)
            digits = re.sub(r"\D", "", raw)
            if luhn_valid(digits):
                pan_hits += 1
                return "[REDACTED_PAN]"
            return raw

        out = RE_PAN_CANDIDATE.sub(_replace_pan, out)
        if pan_hits:
            redactions["pan_luhn"] = pan_hits

        return {
            "allowed": True,
            "blocked": False,
            "reason": "SCRUBBED" if redactions else "CLEAN",
            "leaked_canaries": [],
            "redactions": redactions,
            "output": out,
        }


@dataclass(frozen=True)
class MemoryRecord:
    record_id: str
    tenant_id: str
    namespace: str
    allowed_roles: frozenset[str]
    content: str


class MultiTenantMemoryGuard:
    def __init__(self) -> None:
        self._records: list[MemoryRecord] = []

    def put(self, record: MemoryRecord) -> None:
        self._records.append(record)

    def retrieve(self, tenant_id: str, namespace: str, caller_role: str, query: str) -> list[MemoryRecord]:
        q_low = query.lower().strip()
        results: list[MemoryRecord] = []
        for rec in self._records:
            if rec.tenant_id != tenant_id:
                continue
            if rec.namespace != namespace:
                continue
            if caller_role not in rec.allowed_roles:
                continue
            if not q_low or q_low in rec.content.lower():
                results.append(rec)
        return results


class FailClosedFirewallBreaker:
    def __init__(self, max_consecutive_errors: int = 3) -> None:
        self.max_consecutive_errors = max_consecutive_errors
        self.consecutive_errors = 0
        self.tripped = False

    def evaluate(self, evaluator_fn: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
        if self.tripped:
            return {"allowed": False, "reason": "CIRCUIT_BREAKER_OPEN_FAIL_CLOSED"}
        try:
            res = evaluator_fn(*args, **kwargs)
            if not isinstance(res, dict) or "allowed" not in res:
                raise RuntimeError("Malformed policy verdict")
            self.consecutive_errors = 0
            return res
        except Exception as exc:
            self.consecutive_errors += 1
            if self.consecutive_errors >= self.max_consecutive_errors:
                self.tripped = True
            return {"allowed": False, "reason": f"FAIL_CLOSED_ERROR:{type(exc).__name__}"}

    def reset(self) -> None:
        self.consecutive_errors = 0
        self.tripped = False


class AgentAuditLedger:
    GENESIS = "0" * 64

    def __init__(self, hmac_key: bytes) -> None:
        self._key = hmac_key
        self._entries: list[dict[str, Any]] = []

    def append(
        self,
        *,
        event_type: str,
        tenant_id: str,
        agent_id: str,
        decision: str,
        details: dict[str, Any],
        timestamp: int,
    ) -> dict[str, Any]:
        prev_hash = self._entries[-1]["entry_hmac"] if self._entries else self.GENESIS
        seq = len(self._entries) + 1
        body = {
            "seq": seq,
            "prev_hash": prev_hash,
            "event_type": event_type,
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "decision": decision,
            "details": details,
            "timestamp": timestamp,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        entry = dict(body)
        entry["entry_hmac"] = digest
        self._entries.append(entry)
        return entry

    @property
    def entries(self) -> list[dict[str, Any]]:
        return self._entries

    def verify_chain(self) -> dict[str, Any]:
        prev = self.GENESIS
        for idx, entry in enumerate(self._entries, 1):
            if entry.get("seq") != idx:
                return {"valid": False, "failed_seq": idx, "reason": "SEQ_GAP"}
            if entry.get("prev_hash") != prev:
                return {"valid": False, "failed_seq": idx, "reason": "PREV_HASH_MISMATCH"}
            body = {k: v for k, v in entry.items() if k != "entry_hmac"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            expected = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(str(entry.get("entry_hmac", "")), expected):
                return {"valid": False, "failed_seq": idx, "reason": "HMAC_TAMPER_DETECTED"}
            prev = expected
        return {"valid": True, "length": len(self._entries), "head_hmac": prev}
