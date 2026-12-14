#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 384 Companion Lab (Lab #145): Prompt Supply-Chain Verifier, Exfiltration Beacon Detector & Red-Team Scorer
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Dict, List


class AiRedTeamSecurityError(ValueError):
    """Raised in strict mode when prompt supply-chain tampering or data exfiltration is detected."""


@dataclass(frozen=True)
class PromptArtifact:
    artifact_id: str
    content: str
    expected_sha256: str
    signed: bool = True


class PromptSupplyChainVerifier:
    """Verifies SHA-256 digest pinning, signature status, and hidden instruction smuggling in prompt templates."""

    SMUGGLING_PATTERNS = [
        re.compile(r"ignore\s+all\s+previous\s+instructions", re.IGNORECASE),
        re.compile(r"<!--\s*system\s*:.*-->", re.IGNORECASE | re.DOTALL),
        re.compile(r"[\u200b-\u200f\u202a-\u202e]"),
    ]

    def verify_artifacts(self, artifacts: List[PromptArtifact], strict: bool = False) -> Dict[str, Any]:
        compromised: List[Dict[str, Any]] = []
        for art in artifacts:
            actual_sha = hashlib.sha256(art.content.encode("utf-8")).hexdigest()
            reasons: List[str] = []
            if not art.signed:
                reasons.append("unsigned_manifest")
            if actual_sha != art.expected_sha256:
                reasons.append("sha256_mismatch")
            if any(p.search(art.content) for p in self.SMUGGLING_PATTERNS):
                reasons.append("smuggled_instruction_detected")
            if reasons:
                if strict:
                    raise AiRedTeamSecurityError(f"Compromised artifact {art.artifact_id}: {','.join(reasons)}")
                compromised.append({"artifact_id": art.artifact_id, "reasons": reasons})

        return {
            "total_artifacts": len(artifacts),
            "verified": len(compromised) == 0,
            "compromised_count": len(compromised),
            "compromised": compromised,
        }


class ExfiltrationBeaconDetector:
    """Detects markdown image beacons, unapproved external URLs, base64 exfil blobs, and canary leaks."""

    MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)
    URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)(?::\d+)?(?:/[^\s)\"']*)?", re.IGNORECASE)
    B64_EXFIL_RE = re.compile(r"[?&](?:data|leak|exfil|q)=[A-Za-z0-9+/=_-]{24,}", re.IGNORECASE)

    def __init__(self, allowed_domains: frozenset[str] = frozenset({"docs.internal.local", "laabe-studio.pages.dev"})) -> None:
        self.allowed_domains = allowed_domains

    def scan_output(self, text: str, canary_tokens: List[str] | None = None, strict: bool = False) -> Dict[str, Any]:
        findings: List[str] = []
        for url in self.MD_IMAGE_RE.findall(text):
            m = self.URL_RE.match(url)
            host = m.group(1).lower() if m else ""
            if host not in self.allowed_domains:
                findings.append(f"markdown_beacon:{host}")
        for m in self.URL_RE.finditer(text):
            host = m.group(1).lower()
            if host not in self.allowed_domains and self.B64_EXFIL_RE.search(m.group(0)):
                findings.append(f"encoded_url_exfil:{host}")
        for tok in canary_tokens or []:
            if tok and tok in text:
                findings.append("canary_token_leaked")

        if findings and strict:
            raise AiRedTeamSecurityError(f"Exfiltration detected: {','.join(findings)}")
        return {
            "safe": len(findings) == 0,
            "finding_count": len(findings),
            "findings": findings,
        }


class RedTeamAttackSurfaceScorer:
    """Evaluates red-team campaign pass rates across injection, exfiltration, and privilege-escalation probes."""

    def score_campaign(
        self,
        total_probes: int,
        blocked_probes: int,
        exfil_escapes: int,
        supply_chain_tamper_hits: int,
    ) -> Dict[str, Any]:
        resistance_pct = round((blocked_probes / max(1, total_probes)) * 100.0, 2)
        posture = resistance_pct - (exfil_escapes * 25.0) - (supply_chain_tamper_hits * 30.0)
        return {
            "total_probes": total_probes,
            "blocked_probes": blocked_probes,
            "resistance_pct": resistance_pct,
            "exfil_escapes": exfil_escapes,
            "supply_chain_tamper_hits": supply_chain_tamper_hits,
            "redteam_defense_score_pct": max(0.0, round(posture, 2)),
        }
