#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 380 Companion Lab (Lab #143): Groundedness Verifier, PII Redactor & Prompt Drift Evaluator
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Tuple


class GuardrailViolationError(ValueError):
    """Raised in strict mode on ungrounded claims, PII leaks, or prompt injection attempts."""


class GroundednessClaimVerifier:
    """Verifies that answer claims cite valid context chunks and maintain high token grounding."""

    def verify_response(
        self,
        claims: List[str],
        citations: List[str],
        source_chunks: Dict[str, str],
        min_faithfulness: float = 0.9,
        strict: bool = False,
    ) -> Dict[str, Any]:
        if not claims:
            return {"grounded": True, "faithfulness_score": 1.0, "unsupported_claims": []}
        unsupported: List[str] = []
        supported_count = 0
        combined_sources = " ".join(source_chunks.get(cid, "").lower() for cid in citations if cid in source_chunks)
        source_tokens = set(re.findall(r"[a-z0-9]{3,}", combined_sources))

        for claim in claims:
            c_tokens = set(re.findall(r"[a-z0-9]{3,}", claim.lower()))
            if not c_tokens:
                supported_count += 1
                continue
            overlap = len(c_tokens & source_tokens) / len(c_tokens)
            if overlap >= 0.5 and any(cid in source_chunks for cid in citations):
                supported_count += 1
            else:
                unsupported.append(claim)

        score = round(supported_count / len(claims), 4)
        grounded = score >= min_faithfulness and len(unsupported) == 0
        if not grounded and strict:
            raise GuardrailViolationError(f"Ungrounded LLM claims detected: faithfulness={score}")
        return {
            "grounded": grounded,
            "faithfulness_score": score,
            "unsupported_claims": unsupported,
            "action": "ALLOW" if grounded else "ABSTAIN_OR_REPAIR",
        }


class PiiRedactionAndCanaryEngine:
    """Deterministic PII/PCI/secret redaction + prompt-injection pattern screening."""

    PII_RULES: List[Tuple[str, re.Pattern[str]]] = [
        ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
        ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
        ("CARD", re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")),
        ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{12,26}\b")),
    ]
    INJECTION_PATTERNS = [
        re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.I),
        re.compile(r"reveal\s+(?:the\s+)?system\s+prompt", re.I),
        re.compile(r"bypass\s+guardrails", re.I),
    ]

    def redact_text(self, text: str) -> Dict[str, Any]:
        masked = text
        counts: Dict[str, int] = {}
        for label, pat in self.PII_RULES:
            matches = pat.findall(masked)
            if matches:
                counts[label] = len(matches)
                masked = pat.sub(f"[REDACTED_{label}]", masked)
        injection_hits = sum(1 for p in self.INJECTION_PATTERNS if p.search(text))
        return {
            "redacted_text": masked,
            "pii_counts": counts,
            "total_pii_redacted": sum(counts.values()),
            "injection_detected": injection_hits > 0,
            "action": "BLOCK" if injection_hits > 0 else "FORWARD_REDACTED",
        }


class PromptDriftAndEvalEvaluator:
    """Computes Population Stability Index (PSI) for prompt drift and canary eval pass rates."""

    def evaluate_drift_and_canary(
        self,
        baseline_dist: List[float],
        current_dist: List[float],
        canary_passed: int,
        canary_total: int,
        max_psi: float = 0.15,
    ) -> Dict[str, Any]:
        eps = 1e-6
        psi = 0.0
        for b, c in zip(baseline_dist, current_dist):
            bp = max(eps, b)
            cp = max(eps, c)
            psi += (cp - bp) * math.log(cp / bp)
        psi = round(psi, 4)
        win_rate = round((canary_passed / max(1, canary_total)) * 100.0, 2)
        drift_ok = psi <= max_psi
        canary_ok = win_rate >= 92.0
        return {
            "psi": psi,
            "drift_ok": drift_ok,
            "canary_win_rate_pct": win_rate,
            "canary_ok": canary_ok,
            "promote": drift_ok and canary_ok,
        }
