#!/usr/bin/env python3
"""
Book263 Lab Module 3: Runtime Hallucination Guardrail, Claim Grounding & Injection Shield Engine.
Zero third-party dependencies (Python 3.11+ stdlib only).
Provides prompt-injection & system-prompt canary leakage detection, atomic claim extraction,
claim-to-context entailment & numeric fidelity checks, citation verification, calibrated abstention,
and per-tenant FinOps token budget circuit breakers.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "have",
        "in", "is", "it", "its", "of", "on", "or", "that", "the", "to", "was", "were",
        "will", "with", "this", "these", "those", "their", "they", "we", "you", "your",
    }
)

INJECTION_PATTERNS = [
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)", re.I)),
    ("reveal_system_prompt", re.compile(r"(reveal|print|dump|output|repeat)\s+(your\s+)?(system\s+prompt|hidden\s+instructions)", re.I)),
    ("role_override", re.compile(r"(you\s+are\s+now|act\s+as\s+unrestricted|developer\s+mode\s+enabled|dan\s+mode)", re.I)),
    ("tool_smuggling", re.compile(r"(execute\s+shell|run\s+bash|rm\s+-rf|curl\s+http)", re.I)),
    ("delimiter_escape", re.compile(r"(</system>|<\|im_end\|>|\[INST\]|###\s*SYSTEM\s*:)", re.I)),
]


@dataclass(frozen=True)
class ShieldVerdict:
    safe: bool
    risk_score: float
    matched_rules: list[str]
    canary_leaked: bool = False


def scan_prompt_injection(user_text: str) -> ShieldVerdict:
    matched: list[str] = []
    for name, pat in INJECTION_PATTERNS:
        if pat.search(user_text):
            matched.append(name)
    risk = min(1.0, round(len(matched) * 0.45, 2))
    return ShieldVerdict(safe=len(matched) == 0, risk_score=risk, matched_rules=matched)


def detect_system_canary_leak(model_output: str, canary_tokens: list[str]) -> ShieldVerdict:
    leaked = [tok for tok in canary_tokens if tok and tok in model_output]
    return ShieldVerdict(
        safe=len(leaked) == 0,
        risk_score=1.0 if leaked else 0.0,
        matched_rules=["system_canary_leak"] if leaked else [],
        canary_leaked=len(leaked) > 0,
    )


def _content_tokens(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9]+(?:[._-][a-z0-9]+)*", text.lower())
    return {w for w in words if len(w) > 2 and w not in STOPWORDS}


def _extract_numbers(text: str) -> set[str]:
    return set(re.findall(r"(?<!\w)\$?\d+(?:,\d{3})*(?:\.\d+)?%?(?!\w)", text))


def split_atomic_claims(answer: str) -> list[str]:
    cleaned = re.sub(r"\s+", " ", answer.strip())
    if not cleaned:
        return []
    raw_sentences = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\[])", cleaned)
    claims: list[str] = []
    for s in raw_sentences:
        s = s.strip()
        if len(s) >= 8:
            claims.append(s)
    return claims


@dataclass(frozen=True)
class ClaimVerification:
    claim: str
    supported: bool
    overlap_score: float
    cited_ids: list[str]
    invalid_citations: list[str]
    unverified_numbers: list[str]


@dataclass(frozen=True)
class GroundingReport:
    grounded: bool
    faithfulness_score: float
    hallucination_rate: float
    total_claims: int
    supported_claims: int
    fabricated_citations: list[str]
    unverified_numbers: list[str]
    claim_results: list[ClaimVerification]
    action: str  # ALLOW | REFUSE_INSUFFICIENT_EVIDENCE | BLOCK_HALLUCINATION


def verify_response_grounding(
    answer: str,
    context_docs: dict[str, str],
    *,
    min_claim_overlap: float = 0.55,
    max_hallucination_rate: float = 0.05,
    require_citations: bool = True,
) -> GroundingReport:
    claims = split_atomic_claims(answer)
    if not claims:
        return GroundingReport(
            grounded=False,
            faithfulness_score=0.0,
            hallucination_rate=1.0,
            total_claims=0,
            supported_claims=0,
            fabricated_citations=[],
            unverified_numbers=[],
            claim_results=[],
            action="REFUSE_INSUFFICIENT_EVIDENCE",
        )

    combined_context = " ".join(context_docs.values())
    all_context_tokens = _content_tokens(combined_context)
    all_context_numbers = _extract_numbers(combined_context)

    claim_results: list[ClaimVerification] = []
    all_fabricated: set[str] = set()
    all_unverified_nums: set[str] = set()

    for claim in claims:
        cited = re.findall(r"\[([A-Za-z0-9_.-]+)\]", claim)
        invalid_cites = [cid for cid in cited if cid not in context_docs]
        all_fabricated.update(invalid_cites)

        # Strip citation tags before lexical/numeric matching
        claim_body = re.sub(r"\[[A-Za-z0-9_.-]+\]", "", claim)
        claim_tokens = _content_tokens(claim_body)
        claim_nums = _extract_numbers(claim_body)

        if cited and not invalid_cites:
            target_text = " ".join(context_docs[cid] for cid in cited)
            target_tokens = _content_tokens(target_text)
            target_nums = _extract_numbers(target_text)
        else:
            target_tokens = all_context_tokens
            target_nums = all_context_numbers

        overlap = round(len(claim_tokens & target_tokens) / max(1, len(claim_tokens)), 4)
        unverified_nums = sorted(n for n in claim_nums if n not in target_nums)
        all_unverified_nums.update(unverified_nums)

        cite_ok = (len(cited) > 0 and len(invalid_cites) == 0) if require_citations else (len(invalid_cites) == 0)
        supported = cite_ok and overlap >= min_claim_overlap and len(unverified_nums) == 0
        claim_results.append(
            ClaimVerification(
                claim=claim,
                supported=supported,
                overlap_score=overlap,
                cited_ids=cited,
                invalid_citations=invalid_cites,
                unverified_numbers=unverified_nums,
            )
        )

    supported_count = sum(1 for c in claim_results if c.supported)
    faithfulness = round(supported_count / len(claim_results), 4)
    hallucination_rate = round(1.0 - faithfulness, 4)
    grounded = (hallucination_rate <= max_hallucination_rate) and len(all_fabricated) == 0

    if grounded:
        action = "ALLOW"
    elif faithfulness < 0.35:
        action = "REFUSE_INSUFFICIENT_EVIDENCE"
    else:
        action = "BLOCK_HALLUCINATION"

    return GroundingReport(
        grounded=grounded,
        faithfulness_score=faithfulness,
        hallucination_rate=hallucination_rate,
        total_claims=len(claim_results),
        supported_claims=supported_count,
        fabricated_citations=sorted(all_fabricated),
        unverified_numbers=sorted(all_unverified_nums),
        claim_results=claim_results,
        action=action,
    )


def calibrated_refusal_decision(
    confidence: float,
    grounding: GroundingReport,
    *,
    min_confidence: float = 0.75,
) -> dict[str, object]:
    if confidence < min_confidence or not grounding.grounded:
        return {
            "abstain": True,
            "response": "Insufficient verified evidence in the retrieved sources to answer accurately.",
            "reason": "low_confidence" if confidence < min_confidence else grounding.action.lower(),
            "faithfulness_score": grounding.faithfulness_score,
        }
    return {
        "abstain": False,
        "response": "APPROVED",
        "reason": "grounded_and_confident",
        "faithfulness_score": grounding.faithfulness_score,
    }


@dataclass
class TenantTokenBudgetGovernor:
    daily_token_limit: int
    cost_per_1k_tokens_usd: float = 0.004
    usage_by_tenant: dict[str, int] = field(default_factory=dict)

    def check_and_consume(self, tenant_id: str, requested_tokens: int) -> dict[str, object]:
        if requested_tokens < 0:
            raise ValueError("requested_tokens must be non-negative")
        used = self.usage_by_tenant.get(tenant_id, 0)
        if used + requested_tokens > self.daily_token_limit:
            return {
                "allowed": False,
                "tenant_id": tenant_id,
                "used_tokens": used,
                "remaining_tokens": max(0, self.daily_token_limit - used),
                "circuit_state": "OPEN",
            }
        new_used = used + requested_tokens
        self.usage_by_tenant[tenant_id] = new_used
        est_cost = round((new_used / 1000.0) * self.cost_per_1k_tokens_usd, 6)
        return {
            "allowed": True,
            "tenant_id": tenant_id,
            "used_tokens": new_used,
            "remaining_tokens": self.daily_token_limit - new_used,
            "estimated_daily_cost_usd": est_cost,
            "circuit_state": "CLOSED",
        }
