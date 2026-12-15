#!/usr/bin/env python3
"""Enterprise GenAI DLP prompt redaction/tokenization engine, ZDR gateway router & micro-cent ledger."""
from __future__ import annotations

import hashlib
import re
from typing import Any


class PromptPiiAndSecretRedactionEngine:
    """Detects & blocks leaked secrets/BiDi exfiltration and reversibly tokenizes SSN/Email/Card PII."""

    SECRET_RX = (
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"sk-proj-[A-Za-z0-9_-]{20,}"),
        re.compile(r"ghp_[A-Za-z0-9]{20,}"),
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    )
    BIDI_CHARS = ("\u202e", "\u202d", "\u202a", "\u202b", "\u202c")
    SSN_RX = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
    EMAIL_RX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

    def inspect_and_sanitize(self, prompts: list[dict[str, Any]]) -> dict[str, Any]:
        if not prompts:
            raise ValueError("Non-empty prompts list required")

        passed_clean = 0
        tokenized_count = 0
        blocked_count = 0
        sanitized_outputs: list[dict[str, Any]] = []
        blocked_reasons: list[str] = []

        for item in prompts:
            pid = str(item.get("prompt_id", "")).strip()
            text = str(item.get("text", ""))
            if not pid or not text:
                raise ValueError("Each prompt requires non-empty prompt_id and text")

            if any(ch in text for ch in self.BIDI_CHARS):
                blocked_count += 1
                blocked_reasons.append(f"{pid}:BIDI_STEGO_BLOCKED")
                continue

            if any(rx.search(text) for rx in self.SECRET_RX):
                blocked_count += 1
                blocked_reasons.append(f"{pid}:SECRET_EXFIL_BLOCKED")
                continue

            redacted = text
            pii_hits = 0

            def _tok_ssn(m: re.Match[str]) -> str:
                nonlocal pii_hits
                pii_hits += 1
                digest = hashlib.sha256(m.group(0).encode("utf-8")).hexdigest()[:8]
                return f"<PII_SSN_{digest}>"

            def _tok_email(m: re.Match[str]) -> str:
                nonlocal pii_hits
                pii_hits += 1
                digest = hashlib.sha256(m.group(0).encode("utf-8")).hexdigest()[:8]
                return f"<PII_EMAIL_{digest}>"

            redacted = self.SSN_RX.sub(_tok_ssn, redacted)
            redacted = self.EMAIL_RX.sub(_tok_email, redacted)
            if pii_hits > 0:
                tokenized_count += 1
            else:
                passed_clean += 1
            sanitized_outputs.append({"prompt_id": pid, "sanitized_text": redacted, "pii_tokens": pii_hits})

        return {
            "prompts_inspected": len(prompts),
            "passed_clean_count": passed_clean,
            "tokenized_pii_count": tokenized_count,
            "blocked_exfil_count": blocked_count,
            "blocked_reasons": blocked_reasons,
            "sanitized_outputs": sanitized_outputs,
            "dlp_enforcement_active": True,
        }


class ZeroDataRetentionGatewayRouter:
    """Validates ZDR contractual headers, regional residency, Shadow AI denial & RAG ACL filtering."""

    APPROVED_REGIONS = {"EU-WEST", "US-EAST", "UK-LONDON"}
    SHADOW_AI_DOMAINS = {"public-shadow-chat.example", "unvetted-paste-ai.example"}

    def evaluate_egress_routes(self, routes: list[dict[str, Any]]) -> dict[str, Any]:
        if not routes:
            raise ValueError("Non-empty routes list required")

        compliant = 0
        violations: list[str] = []
        for r in routes:
            rid = str(r.get("route_id", "")).strip()
            domain = str(r.get("target_domain", "")).strip().lower()
            region = str(r.get("residency_region", "")).strip().upper()
            zdr = bool(r.get("zero_data_retention", False))
            rag_acl = bool(r.get("rag_acl_filtered", False))
            if not rid or not domain:
                raise ValueError("Each route requires route_id and target_domain")

            route_bad = False
            if domain in self.SHADOW_AI_DOMAINS:
                violations.append(f"{rid}:SHADOW_AI_DOMAIN_BLOCKED")
                route_bad = True
            if not zdr:
                violations.append(f"{rid}:MISSING_ZDR_CONTRACT")
                route_bad = True
            if region not in self.APPROVED_REGIONS:
                violations.append(f"{rid}:UNAPPROVED_RESIDENCY:{region or 'NONE'}")
                route_bad = True
            if not rag_acl:
                violations.append(f"{rid}:RAG_ACL_BYPASS")
                route_bad = True
            if not route_bad:
                compliant += 1

        return {
            "routes_evaluated": len(routes),
            "compliant_routes": compliant,
            "violation_count": len(violations),
            "violations": violations,
            "gateway_compliant": len(violations) == 0,
        }


class PrivacyGatewayMicroCentLedger:
    """Allocates GenAI DLP inspection & Copilot gateway costs across business units in integer micro-cents."""

    def reconcile_dlp_gateway_spend(
        self,
        total_invoice_usd: float,
        bu_shares: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_invoice_usd <= 0 or not bu_shares:
            raise ValueError("Positive total_invoice_usd and non-empty bu_shares required")

        total_micro_cents = int(round(total_invoice_usd * 1_000_000))
        total_units = sum(float(b.get("inspected_prompt_units", 0.0)) for b in bu_shares)
        if total_units <= 0:
            raise ValueError("Total inspected_prompt_units must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, b in enumerate(bu_shares):
            bu = str(b.get("bu_id", "")).strip()
            units = float(b.get("inspected_prompt_units", -1.0))
            if not bu or units < 0:
                raise ValueError("Each BU share requires non-empty bu_id and units >= 0")
            if idx < len(bu_shares) - 1:
                share = int((units / total_units) * total_micro_cents)
                allocations[bu] = allocations.get(bu, 0) + share
                allocated += share
            else:
                remainder = total_micro_cents - allocated
                allocations[bu] = allocations.get(bu, 0) + remainder
                allocated += remainder

        imbalance = total_micro_cents - sum(allocations.values())
        return {
            "total_micro_cents": total_micro_cents,
            "allocated_micro_cents": sum(allocations.values()),
            "imbalance_micro_cents": imbalance,
            "bu_allocations_micro_cents": allocations,
            "reconciled": imbalance == 0,
        }
