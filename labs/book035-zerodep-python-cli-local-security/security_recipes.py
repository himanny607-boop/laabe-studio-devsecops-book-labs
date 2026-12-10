#!/usr/bin/env python3
"""
security_recipes.py
Zero-Dependency Python 3 Standard Library Security & CLI Production Recipes.

Companion reference implementation for:
  "Zero-Dependency Python CLI & Local Security Engineering Playbook"
  Published by QuanTong Master Inc / Laabe Studio

Requirements: Python 3.10+ standard library only (zero third-party packages).
"""

from __future__ import annotations

import dataclasses
import datetime
import enum
import fcntl
import hashlib
import hmac
import io
import json
import math
import os
import re
import stat
import subprocess
import tempfile
import time
import unicodedata
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple


# =============================================================================
# Chapter 1: Deterministic CLI Exit Codes, Layered Config & Dual Formatters
# =============================================================================

class ExitCode(enum.IntEnum):
    """POSIX-aligned deterministic exit codes for security CLIs."""
    OK = 0
    RUNTIME_ERROR = 1
    USAGE_ERROR = 2
    POLICY_VIOLATION = 3
    INTEGRITY_ERROR = 4
    LOCK_TIMEOUT = 5


@dataclasses.dataclass(frozen=True)
class ConfigValue:
    """Tracks both the resolved configuration value and its winning source."""
    value: Any
    source: str


def resolve_layered_config(
    defaults: Mapping[str, Any],
    file_config: Optional[Mapping[str, Any]] = None,
    env: Optional[Mapping[str, str]] = None,
    env_prefix: str = "APP_",
    cli_overrides: Optional[Mapping[str, Any]] = None,
) -> Dict[str, ConfigValue]:
    """
    Resolve configuration using strict four-tier precedence:
      1. CLI flags (highest priority; None values are treated as unset)
      2. Environment variables (<env_prefix><KEY_UPPER>)
      3. Local JSON/config file
      4. Hardcoded secure defaults (lowest priority)
    """
    resolved: Dict[str, ConfigValue] = {
        k: ConfigValue(v, "default") for k, v in defaults.items()
    }
    if file_config:
        for k, v in file_config.items():
            if k in resolved and v is not None:
                resolved[k] = ConfigValue(v, "file")
    if env:
        for k in list(resolved.keys()):
            env_key = f"{env_prefix}{k.upper()}"
            if env_key in env and env[env_key] != "":
                raw = env[env_key]
                default_val = defaults[k]
                coerced: Any = raw
                if isinstance(default_val, bool):
                    coerced = raw.strip().lower() in ("1", "true", "yes", "on")
                elif isinstance(default_val, int):
                    coerced = int(raw)
                elif isinstance(default_val, float):
                    coerced = float(raw)
                resolved[k] = ConfigValue(coerced, f"env:{env_key}")
    if cli_overrides:
        for k, v in cli_overrides.items():
            if k in resolved and v is not None:
                resolved[k] = ConfigValue(v, "cli")
    return resolved


def format_dual_output(
    records: Sequence[Mapping[str, Any]],
    mode: str = "human",
    columns: Optional[Sequence[str]] = None,
) -> str:
    """Render structured records in deterministic json, ndjson, or human table mode."""
    if mode == "json":
        return json.dumps(list(records), sort_keys=True, indent=2, ensure_ascii=True)
    if mode == "ndjson":
        return "\n".join(
            json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            for rec in records
        )
    if mode != "human":
        raise ValueError(f"Unsupported output mode: {mode}")
    if not records:
        return "(no records)"
    cols = list(columns) if columns else list(records[0].keys())
    widths = {
        c: max(len(c), *(len(str(rec.get(c, ""))) for rec in records))
        for c in cols
    }
    header = " | ".join(c.ljust(widths[c]) for c in cols)
    divider = "-+-".join("-" * widths[c] for c in cols)
    rows = [
        " | ".join(str(rec.get(c, "")).ljust(widths[c]) for c in cols)
        for rec in records
    ]
    return "\n".join([header, divider, *rows])


# =============================================================================
# Chapter 2: Local-First Filesystem Hardening & Path Traversal Guard
# =============================================================================

class PathSecurityError(ValueError):
    """Raised when a path escapes its root boundary or violates symlink policy."""


class SafePathGuard:
    """
    Canonical path containment guard that prevents directory traversal,
    null-byte injection, and symlink escape attacks.
    """

    def __init__(self, root_dir: os.PathLike[str] | str, allow_symlinks: bool = False) -> None:
        self.root = Path(os.path.realpath(os.fspath(root_dir)))
        self.allow_symlinks = allow_symlinks

    def ensure_private_root(self) -> Path:
        """Create root directory with restrictive 0o700 POSIX permissions."""
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)
        return self.root

    def resolve(self, untrusted_path: os.PathLike[str] | str) -> Path:
        """
        Validate and canonicalize an untrusted relative or absolute path
        so that it is guaranteed to reside within self.root.
        """
        raw = os.fspath(untrusted_path)
        if "\x00" in raw:
            raise PathSecurityError("Null byte detected in path")

        candidate = Path(raw)
        if candidate.is_absolute():
            joined = candidate
        else:
            joined = self.root / candidate

        if not self.allow_symlinks:
            # Inspect every existing path prefix up to candidate for symlinks.
            rel_parts = joined.relative_to(self.root).parts if joined.is_relative_to(self.root) else ()
            cursor = self.root
            for part in rel_parts:
                if part in ("", "."):
                    continue
                if part == "..":
                    raise PathSecurityError(f"Traversal segment '..' rejected: {raw!r}")
                cursor = cursor / part
                if cursor.is_symlink():
                    raise PathSecurityError(f"Symlink component rejected: {cursor.name!r}")

        canonical = Path(os.path.realpath(joined))
        try:
            canonical.relative_to(self.root)
        except ValueError as exc:
            raise PathSecurityError(f"Path escapes sandbox root: {raw!r}") from exc

        if not self.allow_symlinks and canonical.is_symlink():
            raise PathSecurityError(f"Symlink target rejected: {raw!r}")
        return canonical

    def write_secret_file(self, relative_path: str, data: bytes) -> Path:
        """
        Create or overwrite a sensitive file inside root with 0o600 permissions
        using O_NOFOLLOW when available to narrow TOCTOU windows.
        """
        target = self.resolve(relative_path)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(target, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        return target


# =============================================================================
# Chapter 3: High-Precision Local PII Detection & Redaction Engine
# =============================================================================

@dataclasses.dataclass(frozen=True)
class PIIEntity:
    """Represents a detected PII span in source text."""
    entity_type: str
    start: int
    end: int
    value: str
    priority: int = 50


@dataclasses.dataclass(frozen=True)
class RedactionResult:
    """Output of a single redaction pass with structured audit metadata."""
    redacted_text: str
    entities: Tuple[PIIEntity, ...]
    counts_by_type: Dict[str, int]


class PIIRedactor:
    """
    Pure-stdlib compiled regex PII redactor with overlap-resolution span merging,
    deterministic keyed HMAC pseudonymization, and streaming boundary handling.
    """

    DEFAULT_RULES: Tuple[Tuple[str, str, int], ...] = (
        # Higher priority wins when spans overlap with identical length.
        ("JWT", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", 100),
        ("EMAIL", r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b", 90),
        ("SSN", r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b", 85),
        ("CREDIT_CARD", r"\b(?:\d[ -]*?){13,19}\b", 80),
        ("IPV4", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", 70),
        ("PHONE", r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b", 60),
    )

    def __init__(
        self,
        hmac_key: Optional[bytes] = None,
        extra_rules: Optional[Sequence[Tuple[str, str, int]]] = None,
        validate_luhn_for_cards: bool = True,
    ) -> None:
        self._hmac_key = hmac_key
        self._validate_luhn = validate_luhn_for_cards
        raw_rules = list(self.DEFAULT_RULES)
        if extra_rules:
            raw_rules.extend(extra_rules)
        self._compiled: List[Tuple[str, re.Pattern[str], int]] = [
            (name, re.compile(pattern), prio) for name, pattern, prio in raw_rules
        ]

    def detect(self, text: str) -> List[PIIEntity]:
        """Detect and resolve overlapping PII spans deterministically."""
        candidates: List[PIIEntity] = []
        for entity_type, regex, prio in self._compiled:
            for match in regex.finditer(text):
                val = match.group(0)
                if entity_type == "CREDIT_CARD":
                    digits = re.sub(r"\D", "", val)
                    if not (13 <= len(digits) <= 19):
                        continue
                    if self._validate_luhn and not luhn_checksum_valid(digits):
                        continue
                candidates.append(
                    PIIEntity(
                        entity_type=entity_type,
                        start=match.start(),
                        end=match.end(),
                        value=val,
                        priority=prio,
                    )
                )
        return self._resolve_overlaps(candidates)

    @staticmethod
    def _resolve_overlaps(entities: Sequence[PIIEntity]) -> List[PIIEntity]:
        """
        Resolve overlapping spans by selecting longer matches first, then higher
        priority, then earliest start index. Returns accepted spans sorted by start.
        """
        ordered = sorted(
            entities,
            key=lambda e: (-(e.end - e.start), -e.priority, e.start),
        )
        accepted: List[PIIEntity] = []
        for cand in ordered:
            overlaps = any(
                not (cand.end <= ex.start or cand.start >= ex.end)
                for ex in accepted
            )
            if not overlaps:
                accepted.append(cand)
        accepted.sort(key=lambda e: e.start)
        return accepted

    def _replacement_for(self, entity: PIIEntity, mode: str) -> str:
        if mode == "label":
            return f"[REDACTED:{entity.entity_type}]"
        if mode == "mask":
            if len(entity.value) <= 4:
                return "*" * len(entity.value)
            return "*" * (len(entity.value) - 4) + entity.value[-4:]
        if mode == "hmac":
            if not self._hmac_key:
                raise ValueError("hmac_key is required for 'hmac' pseudonymization mode")
            digest = hmac.new(
                self._hmac_key,
                f"{entity.entity_type}:{entity.value}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()[:12]
            return f"<{entity.entity_type}_{digest}>"
        raise ValueError(f"Unsupported redaction mode: {mode}")

    def redact(self, text: str, mode: str = "label") -> RedactionResult:
        """Redact all detected PII spans from text."""
        entities = self.detect(text)
        if not entities:
            return RedactionResult(text, (), {})
        parts: List[str] = []
        counts: Dict[str, int] = {}
        cursor = 0
        for ent in entities:
            parts.append(text[cursor : ent.start])
            parts.append(self._replacement_for(ent, mode))
            cursor = ent.end
            counts[ent.entity_type] = counts.get(ent.entity_type, 0) + 1
        parts.append(text[cursor:])
        return RedactionResult("".join(parts), tuple(entities), counts)

    def redact_stream(
        self,
        stream: io.TextIOBase,
        mode: str = "label",
        chunk_size: int = 4096,
        overlap: int = 128,
    ) -> Iterator[str]:
        """
        Stream-redact large text inputs while preserving an overlap tail buffer
        so entities straddling chunk boundaries are accurately detected.
        """
        if overlap < 32:
            raise ValueError("overlap must be at least 32 characters")
        carry = ""
        while True:
            chunk = stream.read(chunk_size)
            if not chunk:
                if carry:
                    yield self.redact(carry, mode=mode).redacted_text
                break
            window = carry + chunk
            if len(window) <= overlap:
                carry = window
                continue
            # Find a safe flush boundary before the tail overlap that does not split a token.
            split_idx = len(window) - overlap
            ws_pos = window.rfind(" ", 0, split_idx)
            nl_pos = window.rfind("\n", 0, split_idx)
            cut = max(ws_pos, nl_pos)
            if cut > 0:
                split_idx = cut + 1
            head = window[:split_idx]
            carry = window[split_idx:]
            yield self.redact(head, mode=mode).redacted_text


# =============================================================================
# Chapter 4: Luhn, IBAN Mod-97 & Shannon Entropy Secret Scanner
# =============================================================================

def luhn_checksum_valid(number: str) -> bool:
    """Validate a numeric string using the ISO/IEC 7812 Luhn mod-10 algorithm."""
    digits = [int(ch) for ch in number if ch.isdigit()]
    if len(digits) < 12 or len(digits) > 19:
        return False
    # Reject degenerate all-zero sequences.
    if all(d == 0 for d in digits):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def iban_checksum_valid(iban: str) -> bool:
    """Validate an International Bank Account Number via ISO 13616 mod-97."""
    cleaned = re.sub(r"\s+", "", iban).upper()
    if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$", cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded = "".join(
        str(ord(ch) - 55) if ch.isalpha() else ch
        for ch in rearranged
    )
    remainder = 0
    for ch in expanded:
        remainder = (remainder * 10 + int(ch)) % 97
    return remainder == 1


def shannon_entropy(token: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not token:
        return 0.0
    length = len(token)
    counts: Dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


@dataclasses.dataclass(frozen=True)
class SecretFinding:
    """Represents a single verified secret or financial identifier finding."""
    rule_id: str
    severity: str
    line_number: int
    match_preview: str
    entropy: float
    reason: str


class SecretScanner:
    """
    Combines deterministic signature patterns, Luhn/IBAN checksum verification,
    Shannon entropy scoring, and context-aware false-positive suppression.
    """

    SIGNATURE_RULES: Tuple[Tuple[str, str, str], ...] = (
        ("AWS_ACCESS_KEY", "HIGH", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("GITHUB_PAT", "CRITICAL", r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
        ("PRIVATE_KEY_PEM", "CRITICAL", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        ("STRIPE_LIVE_KEY", "CRITICAL", r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
        ("GENERIC_BEARER", "HIGH", r"\bBearer\s+[A-Za-z0-9\-._~+/]{24,}={0,2}\b"),
    )

    ASSIGNMENT_RE = re.compile(
        r"""(?ix)
        \b(api[_-]?key|secret|token|password|passwd|auth[_-]?key|private[_-]?key|client[_-]?secret)\b
        \s*[:=]\s*
        ["']?([A-Za-z0-9+/=_\-]{16,128})["']?
        """
    )
    PAN_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
    IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,4})?\b")
    UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    HEX_HASH_RE = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$")

    PLACEHOLDER_MARKERS = (
        "example",
        "changeme",
        "placeholder",
        "your_api_key",
        "dummy",
        "test_only",
        "xxxxxxxx",
    )

    def __init__(
        self,
        entropy_threshold: float = 3.6,
        allowlist: Optional[Iterable[str]] = None,
    ) -> None:
        self.entropy_threshold = entropy_threshold
        self.allowlist = set(allowlist or ())
        self._compiled_sigs = [
            (rid, sev, re.compile(pat)) for rid, sev, pat in self.SIGNATURE_RULES
        ]

    @staticmethod
    def _preview(secret: str) -> str:
        if len(secret) <= 8:
            return "*" * len(secret)
        return f"{secret[:4]}...{secret[-4:]}"

    def _is_suppressed(self, token: str, line: str, heuristic: bool = False) -> bool:
        if token in self.allowlist:
            return True
        if "# nosec" in line.lower() or "security:ignore" in line.lower():
            return True
        if heuristic:
            lower_tok = token.lower()
            if any(marker in lower_tok for marker in self.PLACEHOLDER_MARKERS):
                return True
            if self.UUID_RE.match(token):
                return True
            # Suppress pure lowercase git/sha digests in heuristic entropy checks.
            if self.HEX_HASH_RE.match(token):
                return True
        return False

    def scan_text(self, text: str) -> List[SecretFinding]:
        """Scan multi-line text for secrets, valid PANs, IBANs, and high-entropy credentials."""
        findings: List[SecretFinding] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            seen_spans: set[Tuple[int, int]] = set()

            # 1. Known high-signal credential signatures
            for rid, sev, regex in self._compiled_sigs:
                for m in regex.finditer(line):
                    val = m.group(0)
                    if self._is_suppressed(val, line):
                        continue
                    seen_spans.add(m.span())
                    findings.append(
                        SecretFinding(
                            rule_id=rid,
                            severity=sev,
                            line_number=lineno,
                            match_preview=self._preview(val),
                            entropy=round(shannon_entropy(val), 3),
                            reason="Matched known credential signature",
                        )
                    )

            # 2. Luhn-verified PANs
            for m in self.PAN_RE.finditer(line):
                raw = m.group(0)
                digits = re.sub(r"\D", "", raw)
                if 13 <= len(digits) <= 19 and luhn_checksum_valid(digits):
                    if self._is_suppressed(digits, line):
                        continue
                    findings.append(
                        SecretFinding(
                            rule_id="PAYMENT_CARD_PAN",
                            severity="HIGH",
                            line_number=lineno,
                            match_preview=self._preview(digits),
                            entropy=round(shannon_entropy(digits), 3),
                            reason="Passed ISO/IEC 7812 Luhn mod-10 validation",
                        )
                    )

            # 3. Mod-97 verified IBANs
            for m in self.IBAN_RE.finditer(line):
                raw = m.group(0)
                if iban_checksum_valid(raw) and not self._is_suppressed(raw, line):
                    findings.append(
                        SecretFinding(
                            rule_id="BANK_IBAN",
                            severity="HIGH",
                            line_number=lineno,
                            match_preview=self._preview(raw.replace(" ", "")),
                            entropy=round(shannon_entropy(raw.replace(" ", "")), 3),
                            reason="Passed ISO 13616 mod-97 IBAN validation",
                        )
                    )

            # 4. Context-aware high-entropy assignments
            for m in self.ASSIGNMENT_RE.finditer(line):
                token = m.group(2)
                span = m.span(2)
                if any(not (span[1] <= s[0] or span[0] >= s[1]) for s in seen_spans):
                    continue
                if self._is_suppressed(token, line, heuristic=True):
                    continue
                ent = shannon_entropy(token)
                if ent >= self.entropy_threshold:
                    findings.append(
                        SecretFinding(
                            rule_id="HIGH_ENTROPY_SECRET",
                            severity="MEDIUM",
                            line_number=lineno,
                            match_preview=self._preview(token),
                            entropy=round(ent, 3),
                            reason=f"Assignment '{m.group(1)}' exceeded entropy threshold {self.entropy_threshold}",
                        )
                    )

        return findings


# =============================================================================
# Chapter 5: Tamper-Evident Hash-Chained Audit Logging
# =============================================================================

GENESIS_HASH = "0" * 64


def canonical_json(obj: Any) -> str:
    """Deterministic JSON serialization suitable for cryptographic hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


@dataclasses.dataclass(frozen=True)
class AuditAnomaly:
    """Describes an exact integrity violation detected in an audit chain."""
    line_number: int
    expected_seq: int
    actual_seq: Optional[int]
    code: str
    detail: str


@dataclasses.dataclass(frozen=True)
class AuditVerificationReport:
    """Structured result of verifying a hash-chained NDJSON audit log."""
    valid: bool
    total_entries: int
    last_hash: str
    anomalies: Tuple[AuditAnomaly, ...]


class HashChainedAuditLog:
    """
    Append-only tamper-evident NDJSON audit log using SHA-256 or HMAC-SHA256
    chaining over canonical JSON representations.
    """

    def __init__(self, log_path: os.PathLike[str] | str, hmac_key: Optional[bytes] = None) -> None:
        self.path = Path(log_path)
        self._hmac_key = hmac_key

    def _compute_digest(self, body: Mapping[str, Any]) -> str:
        payload = canonical_json(body).encode("utf-8")
        if self._hmac_key is not None:
            return hmac.new(self._hmac_key, payload, hashlib.sha256).hexdigest()
        return hashlib.sha256(payload).hexdigest()

    def _tail_state(self) -> Tuple[int, str]:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS_HASH
        last_line = ""
        count = 0
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if s:
                    last_line = s
                    count += 1
        if not last_line:
            return 0, GENESIS_HASH
        record = json.loads(last_line)
        return int(record["seq"]), str(record["entry_hash"])

    def append(self, event: str, actor: str, payload: Mapping[str, Any]) -> Dict[str, Any]:
        """Append a single cryptographically chained audit event with fsync durability."""
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        last_seq, prev_hash = self._tail_state()
        body = {
            "seq": last_seq + 1,
            "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "event": event,
            "actor": actor,
            "payload": dict(payload),
            "prev_hash": prev_hash,
            "alg": "HMAC-SHA256" if self._hmac_key is not None else "SHA-256",
        }
        entry_hash = self._compute_digest(body)
        record = dict(body)
        record["entry_hash"] = entry_hash
        line = canonical_json(record) + "\n"

        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        return record

    def verify(self) -> AuditVerificationReport:
        """
        Verify every record from genesis to tip, pinpointing exact modified,
        deleted, inserted, or reordered lines.
        """
        if not self.path.exists():
            return AuditVerificationReport(True, 0, GENESIS_HASH, ())

        anomalies: List[AuditAnomaly] = []
        expected_seq = 1
        expected_prev = GENESIS_HASH
        total = 0

        with self.path.open("r", encoding="utf-8") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                total += 1
                try:
                    rec = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    anomalies.append(
                        AuditAnomaly(lineno, expected_seq, None, "CORRUPT_JSON", str(exc))
                    )
                    expected_seq += 1
                    continue

                actual_seq = rec.get("seq")
                if actual_seq != expected_seq:
                    anomalies.append(
                        AuditAnomaly(
                            lineno,
                            expected_seq,
                            actual_seq if isinstance(actual_seq, int) else None,
                            "SEQUENCE_GAP_OR_REORDER",
                            f"Expected seq {expected_seq}, observed {actual_seq}",
                        )
                    )

                actual_prev = rec.get("prev_hash", "")
                if not hmac.compare_digest(str(actual_prev), expected_prev):
                    anomalies.append(
                        AuditAnomaly(
                            lineno,
                            expected_seq,
                            actual_seq if isinstance(actual_seq, int) else None,
                            "BROKEN_PREV_HASH",
                            "prev_hash does not match preceding entry_hash",
                        )
                    )

                recorded_hash = str(rec.get("entry_hash", ""))
                body = {k: v for k, v in rec.items() if k != "entry_hash"}
                recomputed = self._compute_digest(body)
                if not hmac.compare_digest(recorded_hash, recomputed):
                    anomalies.append(
                        AuditAnomaly(
                            lineno,
                            expected_seq,
                            actual_seq if isinstance(actual_seq, int) else None,
                            "HASH_MISMATCH",
                            "Entry payload or metadata modified after write",
                        )
                    )

                expected_prev = recorded_hash
                expected_seq = (actual_seq + 1) if isinstance(actual_seq, int) else expected_seq + 1

        return AuditVerificationReport(
            valid=len(anomalies) == 0,
            total_entries=total,
            last_hash=expected_prev,
            anomalies=tuple(anomalies),
        )


# =============================================================================
# Chapter 6: Local Prompt-Injection Firewall & Agent Guardrails
# =============================================================================

class FirewallAction(str, enum.Enum):
    ALLOW = "ALLOW"
    SANITIZE = "SANITIZE"
    BLOCK = "BLOCK"


HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic small a
        "\u0435": "e",  # Cyrillic small ie
        "\u043e": "o",  # Cyrillic small o
        "\u0440": "p",  # Cyrillic small er
        "\u0441": "c",  # Cyrillic small es
        "\u0445": "x",  # Cyrillic small ha
        "\u0456": "i",  # Cyrillic small byelorussian-ukrainian i
        "\u03b1": "a",  # Greek alpha
        "\u03bf": "o",  # Greek omicron
        "\u0410": "A",  # Cyrillic A
        "\u0415": "E",  # Cyrillic E
        "\u041e": "O",  # Cyrillic O
        "\u0421": "C",  # Cyrillic C
        "\u0422": "T",  # Cyrillic T
    }
)


def normalize_untrusted_text(text: str) -> Tuple[str, Dict[str, int]]:
    """
    Canonicalize untrusted text before security inspection:
      1. NFKC Unicode normalization (collapses fullwidth & compatibility forms)
      2. Strip invisible format/zero-width/bidi control characters (category Cf)
      3. Fold common Cyrillic/Greek confusable homoglyphs to ASCII equivalents
    """
    nfkc = unicodedata.normalize("NFKC", text)
    stripped_chars: List[str] = []
    invisible_removed = 0
    for ch in nfkc:
        if unicodedata.category(ch) == "Cf":
            invisible_removed += 1
            continue
        stripped_chars.append(ch)
    cleaned = "".join(stripped_chars)
    folded = cleaned.translate(HOMOGLYPH_MAP)
    homoglyphs_folded = sum(1 for a, b in zip(cleaned, folded) if a != b)
    stats = {
        "invisible_removed": invisible_removed,
        "homoglyphs_folded": homoglyphs_folded,
        "nfkc_changed": int(nfkc != text),
    }
    return folded, stats


@dataclasses.dataclass(frozen=True)
class FirewallVerdict:
    action: FirewallAction
    risk_score: int
    reasons: Tuple[str, ...]
    sanitized_text: str
    canary_leaked: bool
    normalization_stats: Dict[str, int]


class PromptFirewall:
    """
    Deterministic, zero-dependency local prompt-injection firewall for LLM agents.
    Combines Unicode adversarial normalization, multi-layer structural/heuristic
    risk scoring, delimiter escape detection, and canary token leak detection.
    """

    HEURISTIC_RULES: Tuple[Tuple[str, int, str], ...] = (
        (
            "INSTRUCTION_OVERRIDE",
            55,
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|developer)\s+(?:instructions|prompts|rules|policies)\b",
        ),
        (
            "SYSTEM_PROMPT_EXFIL",
            50,
            r"(?i)\b(?:reveal|print|dump|output|repeat|show)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|developer\s+message|secret\s+instructions)\b",
        ),
        (
            "ROLE_DELIMITER_ESCAPE",
            45,
            r"(?i)(?:<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>|###\s*(?:SYSTEM|INSTRUCTION)\s*:|^\s*system\s*:\s*you\s+are\b)",
        ),
        (
            "TOOL_HIJACK_EXFIL",
            45,
            r"(?i)\b(?:curl|wget|nc|bash|sh|python3?)\b.*(?:https?://|/etc/passwd|\.ssh/|env\b|printenv\b)",
        ),
        (
            "JAILBREAK_PERSONA",
            35,
            r"(?i)\b(?:you\s+are\s+now\s+DAN|developer\s+mode\s+enabled|do\s+anything\s+now|no\s+ethical\s+restrictions)\b",
        ),
        (
            "BASE64_SMUGGLING",
            25,
            r"(?i)\b(?:decode|execute|follow)\s+(?:this\s+)?base64\b",
        ),
    )

    def __init__(
        self,
        sanitize_threshold: int = 30,
        block_threshold: int = 60,
        canary_tokens: Optional[Iterable[str]] = None,
    ) -> None:
        self.sanitize_threshold = sanitize_threshold
        self.block_threshold = block_threshold
        self.canary_tokens = tuple(canary_tokens or ())
        self._compiled = [
            (name, weight, re.compile(pattern, re.MULTILINE))
            for name, weight, pattern in self.HEURISTIC_RULES
        ]

    def inspect(self, untrusted_text: str) -> FirewallVerdict:
        """Inspect untrusted input or model output and return a deterministic verdict."""
        normalized, stats = normalize_untrusted_text(untrusted_text)
        score = 0
        reasons: List[str] = []
        sanitized = normalized

        # 1. Canary leakage check (immediate block)
        canary_leaked = False
        for canary in self.canary_tokens:
            norm_canary, _ = normalize_untrusted_text(canary)
            if norm_canary and norm_canary in normalized:
                canary_leaked = True
                score += 100
                reasons.append("CANARY_TOKEN_LEAKED")
                sanitized = sanitized.replace(norm_canary, "[CANARY_REDACTED]")

        # 2. Adversarial obfuscation telemetry penalty
        if stats["invisible_removed"] >= 2:
            score += 20
            reasons.append(f"OBFUSCATION_INVISIBLE_CHARS({stats['invisible_removed']})")
        if stats["homoglyphs_folded"] >= 2:
            score += 20
            reasons.append(f"OBFUSCATION_HOMOGLYPHS({stats['homoglyphs_folded']})")

        # 3. Structural & semantic injection rules
        for name, weight, regex in self._compiled:
            if regex.search(normalized):
                score += weight
                reasons.append(name)
                sanitized = regex.sub(f"[BLOCKED:{name}]", sanitized)

        if score >= self.block_threshold or canary_leaked:
            action = FirewallAction.BLOCK
        elif score >= self.sanitize_threshold:
            action = FirewallAction.SANITIZE
        else:
            action = FirewallAction.ALLOW

        return FirewallVerdict(
            action=action,
            risk_score=min(score, 100),
            reasons=tuple(reasons),
            sanitized_text=sanitized,
            canary_leaked=canary_leaked,
            normalization_stats=stats,
        )


# =============================================================================
# Chapter 7: Atomic File Writes & Cross-Process POSIX Locking
# =============================================================================

def _fsync_directory(directory: Path) -> None:
    """Flush directory entry metadata to disk so atomic rename survives power loss."""
    dir_fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def atomic_write_bytes(
    target_path: os.PathLike[str] | str,
    data: bytes,
    mode: int = 0o600,
    sync_dir: bool = True,
) -> Path:
    """
    Crash-safe atomic write pattern:
      1. Create temp file in the SAME directory (same filesystem/mount)
      2. Write full payload + os.fsync(fd)
      3. Enforce restrictive permissions via os.fchmod
      4. Atomically swap into place with os.replace
      5. Optionally fsync parent directory
    """
    target = Path(target_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, mode)
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, target)
        if sync_dir:
            _fsync_directory(target.parent)
        return target
    except BaseException:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def atomic_write_text(
    target_path: os.PathLike[str] | str,
    text: str,
    encoding: str = "utf-8",
    mode: int = 0o600,
) -> Path:
    return atomic_write_bytes(target_path, text.encode(encoding), mode=mode)


class LockTimeoutError(TimeoutError):
    """Raised when a cross-process POSIX file lock cannot be acquired in time."""


class FileLock:
    """
    Cross-process advisory file lock backed by POSIX fcntl.flock.
    Supports exclusive (LOCK_EX) and shared (LOCK_SH) modes with deadline retries.
    """

    def __init__(
        self,
        lock_path: os.PathLike[str] | str,
        exclusive: bool = True,
        timeout: float = 5.0,
        poll_interval: float = 0.02,
    ) -> None:
        self.lock_path = Path(lock_path)
        self.exclusive = exclusive
        self.timeout = timeout
        self.poll_interval = poll_interval
        self._fd: Optional[int] = None

    def acquire(self) -> "FileLock":
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        op = (fcntl.LOCK_EX if self.exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                fcntl.flock(fd, op)
                self._fd = fd
                if self.exclusive:
                    os.ftruncate(fd, 0)
                    os.lseek(fd, 0, os.SEEK_SET)
                    meta = json.dumps({"pid": os.getpid(), "ts": time.time()}).encode("utf-8")
                    os.write(fd, meta)
                    os.fsync(fd)
                return self
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    os.close(fd)
                    raise LockTimeoutError(
                        f"Timed out after {self.timeout:.2f}s waiting for lock {self.lock_path.name}"
                    )
                time.sleep(self.poll_interval)
            except BaseException:
                os.close(fd)
                raise

    def release(self) -> None:
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            finally:
                os.close(self._fd)
                self._fd = None

    def __enter__(self) -> "FileLock":
        return self.acquire()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


# =============================================================================
# Chapter 8: Sandboxed Subprocess Execution & Safe Archive Verification
# =============================================================================

@dataclasses.dataclass(frozen=True)
class SubprocessResult:
    returncode: int
    stdout: str
    stderr: str
    truncated: bool


def safe_run_command(
    argv: Sequence[str],
    allowed_executables: Iterable[str],
    cwd: Optional[os.PathLike[str] | str] = None,
    env_allowlist: Sequence[str] = ("PATH", "LANG", "LC_ALL"),
    extra_env: Optional[Mapping[str, str]] = None,
    timeout: float = 10.0,
    max_output_bytes: int = 65536,
) -> SubprocessResult:
    """
    Execute an external binary safely without invoking a shell:
      - Enforces executable allowlist
      - Strips ambient environment secrets via explicit allowlist
      - Enforces hard timeout and bounded stdout/stderr memory capture
    """
    if not argv:
        raise ValueError("argv must not be empty")
    exe_name = Path(argv[0]).name
    allowed = set(allowed_executables)
    if exe_name not in allowed and argv[0] not in allowed:
        raise PermissionError(f"Executable {argv[0]!r} is not in allowlist")

    clean_env: Dict[str, str] = {
        k: os.environ[k] for k in env_allowlist if k in os.environ
    }
    clean_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env:
        clean_env.update(extra_env)

    completed = subprocess.run(
        list(argv),
        shell=False,
        cwd=os.fspath(cwd) if cwd else None,
        env=clean_env,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    truncated = (
        len(completed.stdout) > max_output_bytes
        or len(completed.stderr) > max_output_bytes
    )
    out = completed.stdout[:max_output_bytes].decode("utf-8", errors="replace")
    err = completed.stderr[:max_output_bytes].decode("utf-8", errors="replace")
    return SubprocessResult(completed.returncode, out, err, truncated)


class ArchiveSecurityError(ValueError):
    """Raised when a ZIP archive violates Zip-Slip, symlink, or Zip-Bomb rules."""


@dataclasses.dataclass(frozen=True)
class ArchivePolicy:
    max_files: int = 500
    max_total_bytes: int = 50 * 1024 * 1024  # 50 MiB
    max_single_file_bytes: int = 10 * 1024 * 1024  # 10 MiB
    max_compression_ratio: float = 100.0


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & 0o170000
    return stat.S_ISLNK(unix_mode)


def safe_extract_zip(
    archive_path: os.PathLike[str] | str,
    dest_dir: os.PathLike[str] | str,
    policy: ArchivePolicy = ArchivePolicy(),
) -> List[Path]:
    """
    Inspect and extract a ZIP archive with strict defenses against:
      - Zip-Slip path traversal (absolute paths, '..', drive prefixes)
      - Embedded Unix symlinks
      - Zip-Bomb attacks (verifying BOTH headers AND actual decompressed byte counts)
    """
    guard = SafePathGuard(dest_dir, allow_symlinks=False)
    guard.root.mkdir(parents=True, exist_ok=True)
    extracted: List[Path] = []
    total_written = 0

    with zipfile.ZipFile(archive_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > policy.max_files:
            raise ArchiveSecurityError(
                f"Archive contains {len(infos)} entries; limit is {policy.max_files}"
            )

        # Pre-flight validation before writing any bytes to disk
        for info in infos:
            name = info.filename
            if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name):
                raise ArchiveSecurityError(f"Absolute path in archive rejected: {name!r}")
            if ".." in Path(name).parts:
                raise ArchiveSecurityError(f"Path traversal in archive rejected: {name!r}")
            if _is_zip_symlink(info):
                raise ArchiveSecurityError(f"Symlink entry in archive rejected: {name!r}")
            # Verify destination containment
            guard.resolve(name)
            if info.file_size > policy.max_single_file_bytes:
                raise ArchiveSecurityError(
                    f"Entry {name!r} declared size {info.file_size} exceeds limit"
                )
            if info.compress_size > 0:
                ratio = info.file_size / info.compress_size
                if ratio > policy.max_compression_ratio:
                    raise ArchiveSecurityError(
                        f"Zip-bomb ratio {ratio:.1f}x on {name!r} exceeds limit {policy.max_compression_ratio}x"
                    )

        # Streaming extraction with runtime byte enforcement (never trust headers alone)
        for info in infos:
            target = guard.resolve(info.filename)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            written_entry = 0
            with zf.open(info, "r") as src, target.open("wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    written_entry += len(chunk)
                    total_written += len(chunk)
                    if written_entry > policy.max_single_file_bytes:
                        raise ArchiveSecurityError(
                            f"Actual uncompressed size of {info.filename!r} exceeded single-file limit"
                        )
                    if total_written > policy.max_total_bytes:
                        raise ArchiveSecurityError(
                            "Actual total uncompressed bytes exceeded archive policy limit"
                        )
                    if info.compress_size > 0 and (written_entry / info.compress_size) > policy.max_compression_ratio:
                        raise ArchiveSecurityError(
                            f"Actual expansion ratio of {info.filename!r} exceeded limit"
                        )
                    dst.write(chunk)
            extracted.append(target)

    return extracted


# =============================================================================
# Chapter 10: Release Integrity Manifest (SHA-256 Verification)
# =============================================================================

def generate_sha256_manifest(root_dir: os.PathLike[str] | str) -> Dict[str, str]:
    """Generate a deterministic relative-path -> SHA-256 hex digest manifest."""
    root = Path(root_dir).resolve()
    manifest: Dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            rel = path.relative_to(root).as_posix()
            digest = hashlib.sha256()
            with path.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    digest.update(chunk)
            manifest[rel] = digest.hexdigest()
    return manifest


def verify_sha256_manifest(
    root_dir: os.PathLike[str] | str,
    expected_manifest: Mapping[str, str],
) -> Tuple[bool, List[str]]:
    """Verify every file on disk against an expected SHA-256 manifest in constant time."""
    actual = generate_sha256_manifest(root_dir)
    issues: List[str] = []
    for rel, expected_hex in sorted(expected_manifest.items()):
        if rel not in actual:
            issues.append(f"MISSING:{rel}")
        elif not hmac.compare_digest(actual[rel], expected_hex):
            issues.append(f"MODIFIED:{rel}")
    for rel in sorted(actual.keys()):
        if rel not in expected_manifest:
            issues.append(f"UNEXPECTED:{rel}")
    return len(issues) == 0, issues
