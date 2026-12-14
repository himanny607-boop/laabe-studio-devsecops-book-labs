#!/usr/bin/env python3
"""
Book 340 (340th Milestone) Companion Lab (Lab #123) -- Tamper-Evident HMAC-SHA256 Compliance Evidence Chain
Zero-dependency Python 3.11+ append-only compliance evidence ledger with zero-PII/ePHI firewall
and SOC2 Type II observation-window coverage scoring.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Set, Tuple


PII_EPHI_PATTERNS = [
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credit_card", re.compile(r"\b(?:4\d{3}|5[1-5]\d{2})[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("mrn", re.compile(r"\bMRN[-:# ]?\d{6,12}\b", re.IGNORECASE)),
]


@dataclass
class EvidenceRecord:
    seq: int
    collected_at_utc: str
    control_id: str
    framework: str
    artifact_name: str
    artifact_sha256: str
    status: str            # PASS | FAIL | EXCEPTION_APPROVED
    collector_id: str
    prev_hash: str
    record_hmac: str


class ComplianceEvidenceLedger:
    """Append-only HMAC-SHA256 evidence chain blocking raw PII/ePHI leakage fail-closed."""

    GENESIS_HASH = "0" * 64

    def __init__(self, hmac_key: bytes) -> None:
        if not hmac_key or len(hmac_key) < 16:
            raise ValueError("hmac_key must be >= 16 bytes")
        self._key = hmac_key
        self._records: List[EvidenceRecord] = []

    @staticmethod
    def detect_pii_ephi(text: str) -> List[str]:
        return [name for name, pat in PII_EPHI_PATTERNS if pat.search(text)]

    def _sign(self, payload: Dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._key, raw, hashlib.sha256).hexdigest()

    def append_evidence(
        self,
        collected_at_utc: str,
        control_id: str,
        framework: str,
        artifact_name: str,
        artifact_sha256: str,
        status: str,
        collector_id: str,
    ) -> EvidenceRecord:
        fields = [collected_at_utc, control_id, framework, artifact_name, artifact_sha256, status, collector_id]
        if any(not str(f).strip() for f in fields):
            raise ValueError("All evidence record fields must be non-empty")
        for f in fields:
            hits = self.detect_pii_ephi(str(f))
            if hits:
                raise ValueError(f"PII/ePHI pattern detected ({hits}) in evidence metadata; rejected fail-closed")
        if status not in ("PASS", "FAIL", "EXCEPTION_APPROVED"):
            raise ValueError(f"Invalid status: {status}")
        if not re.fullmatch(r"[0-9a-f]{64}", artifact_sha256):
            raise ValueError("artifact_sha256 must be a 64-char lowercase hex SHA-256 digest")

        seq = len(self._records) + 1
        prev_hash = self._records[-1].record_hmac if self._records else self.GENESIS_HASH
        core = {
            "seq": seq,
            "collected_at_utc": collected_at_utc,
            "control_id": control_id,
            "framework": framework,
            "artifact_name": artifact_name,
            "artifact_sha256": artifact_sha256,
            "status": status,
            "collector_id": collector_id,
            "prev_hash": prev_hash,
        }
        sig = self._sign(core)
        rec = EvidenceRecord(**core, record_hmac=sig)
        self._records.append(rec)
        return rec

    def verify_chain(self) -> Tuple[bool, str]:
        prev = self.GENESIS_HASH
        for idx, rec in enumerate(self._records, start=1):
            if rec.seq != idx:
                return False, f"Sequence mismatch at index {idx}"
            if rec.prev_hash != prev:
                return False, f"Broken hash chain at seq={rec.seq}"
            d = asdict(rec)
            actual = d.pop("record_hmac")
            expected = self._sign(d)
            if not hmac.compare_digest(actual, expected):
                return False, f"HMAC tamper detected at seq={rec.seq}"
            prev = actual
        return True, f"VERIFIED:{len(self._records)}"

    def observation_window_coverage(self, required_controls: Set[str]) -> Dict[str, Any]:
        if not required_controls:
            return {"coverage_pct": 100.0, "passed": [], "missing": [], "failed": []}
        latest_status: Dict[str, str] = {}
        for r in self._records:
            latest_status[r.control_id] = r.status
        passed = sorted(c for c in required_controls if latest_status.get(c) in ("PASS", "EXCEPTION_APPROVED"))
        failed = sorted(c for c in required_controls if latest_status.get(c) == "FAIL")
        missing = sorted(c for c in required_controls if c not in latest_status)
        cov = round((len(passed) / len(required_controls)) * 100.0, 2)
        return {"coverage_pct": cov, "passed": passed, "failed": failed, "missing": missing}

    def records(self) -> List[EvidenceRecord]:
        return list(self._records)
