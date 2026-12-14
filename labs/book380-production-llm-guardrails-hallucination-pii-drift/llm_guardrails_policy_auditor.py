#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 380 Companion Lab (Lab #143): Production LLM Guardrails Policy Auditor
18 deterministic rules (LLMG001..LLMG018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_llm_guardrails_policy() -> Dict[str, Any]:
    return {
        "hallucination_and_grounding": {
            "require_rag_citation_grounding": True,
            "min_faithfulness_score": 0.92,
            "abstain_on_low_evidence": True,
            "strict_json_schema_validation": True,
            "deterministic_seed_replay_enabled": True,
        },
        "pii_and_injection_defense": {
            "pre_inference_pii_redaction": True,
            "post_inference_pii_leak_scanner": True,
            "prompt_injection_classifier_enabled": True,
            "system_prompt_delimiter_isolation": True,
            "tool_call_allowlist_enforced": True,
            "block_cross_tenant_rag_leakage": True,
        },
        "prompt_drift_and_eval": {
            "prompt_version_sha_pinning": True,
            "max_prompt_drift_psi": 0.12,
            "canary_golden_eval_gate": True,
            "min_eval_win_rate_pct": 95.0,
        },
        "runtime_circuit_breakers": {
            "max_agent_loop_steps": 8,
            "output_toxicity_policy_enabled": True,
            "guardrail_latency_budget_ms": 150,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("LLMG001", "error", "Require inline source citations for all factual RAG claims", lambda p: _get(p, "hallucination_and_grounding", "require_rag_citation_grounding") is True, "Enforce grounded citation spans before returning RAG answers to users."),
    ("LLMG002", "error", "Enforce minimum faithfulness score >= 0.90 across grounded generations", lambda p: isinstance(_get(p, "hallucination_and_grounding", "min_faithfulness_score"), (int, float)) and 0.90 <= _get(p, "hallucination_and_grounding", "min_faithfulness_score") <= 1.0, "Reject or abstain whenever NLI/citation faithfulness drops below 0.90."),
    ("LLMG003", "error", "Abstain cleanly when retrieved context falls below evidence threshold", lambda p: _get(p, "hallucination_and_grounding", "abstain_on_low_evidence") is True, "Return verified abstention message instead of guessing when context is weak."),
    ("LLMG004", "error", "Validate structured LLM outputs against strict JSON Schema before execution", lambda p: _get(p, "hallucination_and_grounding", "strict_json_schema_validation") is True, "Enforce typed JSON Schema validation with bounded repair retries."),
    ("LLMG005", "warning", "Enable deterministic replay seeds and temperature caps for regression audits", lambda p: _get(p, "hallucination_and_grounding", "deterministic_seed_replay_enabled") is True, "Pin model snapshots, seeds, and low temperatures for reproducible guardrail tests."),
    ("LLMG006", "error", "Redact PII/PHI/PCI tokens prior to external LLM API inference", lambda p: _get(p, "pii_and_injection_defense", "pre_inference_pii_redaction") is True, "Mask SSN, email, credit card, and API secrets before outbound model calls."),
    ("LLMG007", "error", "Scan LLM responses post-inference to block residual PII or secret leaks", lambda p: _get(p, "pii_and_injection_defense", "post_inference_pii_leak_scanner") is True, "Run deterministic regex/entropy egress scanner on every streamed response."),
    ("LLMG008", "error", "Enforce multi-layer prompt injection & jailbreak classifier on untrusted inputs", lambda p: _get(p, "pii_and_injection_defense", "prompt_injection_classifier_enabled") is True, "Block indirect RAG and user-turn instruction overrides before model execution."),
    ("LLMG009", "warning", "Isolate system instructions from user/retrieved data via cryptographic delimiters", lambda p: _get(p, "pii_and_injection_defense", "system_prompt_delimiter_isolation") is True, "Separate trusted system policies from untrusted context frames."),
    ("LLMG010", "error", "Enforce strict tool-call allowlist and parameter schema bounds", lambda p: _get(p, "pii_and_injection_defense", "tool_call_allowlist_enforced") is True, "Permit only declared read/write tools with strict argument bounds."),
    ("LLMG011", "error", "Enforce tenant_id ACL filtering across vector retrieval to block cross-tenant leaks", lambda p: _get(p, "pii_and_injection_defense", "block_cross_tenant_rag_leakage") is True, "Apply mandatory tenant_id metadata filters before vector similarity ranking."),
    ("LLMG012", "error", "Pin production system prompts and model checkpoints by immutable SHA digest", lambda p: _get(p, "prompt_drift_and_eval", "prompt_version_sha_pinning") is True, "Prevent silent provider checkpoint shifts or unreviewed prompt edits."),
    ("LLMG013", "error", "Bound embedding/output prompt drift PSI <= 0.15 against golden baseline", lambda p: isinstance(_get(p, "prompt_drift_and_eval", "max_prompt_drift_psi"), (int, float)) and 0.0 < _get(p, "prompt_drift_and_eval", "max_prompt_drift_psi") <= 0.15, "Trip drift alerts and roll back prompts when PSI exceeds 0.15."),
    ("LLMG014", "error", "Require golden dataset canary evaluation gate prior to prompt/model rollout", lambda p: _get(p, "prompt_drift_and_eval", "canary_golden_eval_gate") is True, "Execute offline adversarial and golden eval suites on every prompt PR."),
    ("LLMG015", "warning", "Require >= 92% golden eval win-rate before full traffic promotion", lambda p: isinstance(_get(p, "prompt_drift_and_eval", "min_eval_win_rate_pct"), (int, float)) and 92.0 <= _get(p, "prompt_drift_and_eval", "min_eval_win_rate_pct") <= 100.0, "Gate canary promotion on >= 92% golden eval accuracy."),
    ("LLMG016", "warning", "Cap autonomous agent reasoning loops <= 12 steps to halt runaway cost", lambda p: isinstance(_get(p, "runtime_circuit_breakers", "max_agent_loop_steps"), (int, float)) and 1 <= _get(p, "runtime_circuit_breakers", "max_agent_loop_steps") <= 12, "Enforce hard step and token budgets on tool-calling agents."),
    ("LLMG017", "warning", "Enforce output toxicity, bias, and compliance policy filters", lambda p: _get(p, "runtime_circuit_breakers", "output_toxicity_policy_enabled") is True, "Screen generated text for unsafe, abusive, or non-compliant content."),
    ("LLMG018", "warning", "Bound synchronous guardrail pipeline overhead <= 200 ms p95", lambda p: isinstance(_get(p, "runtime_circuit_breakers", "guardrail_latency_budget_ms"), (int, float)) and 10 <= _get(p, "runtime_circuit_breakers", "guardrail_latency_budget_ms") <= 200, "Keep inline regex, schema, and classifier guardrails <= 200 ms p95."),
]


def audit_llm_guardrails_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(policy, dict):
        policy = {}
    findings: List[Dict[str, Any]] = []
    sarif_results: List[Dict[str, Any]] = []
    blocking_failed = False

    for rule_id, level, title, predicate, remediation in RULE_CATALOG:
        ok = False
        try:
            ok = bool(predicate(policy))
        except Exception:
            ok = False
        if not ok:
            if level == "error":
                blocking_failed = True
            findings.append({
                "rule_id": rule_id,
                "level": level,
                "title": title,
                "remediation": remediation,
            })
            sarif_results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{title} — {remediation}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "llm-guardrails-policy.json"}}}],
            })

    total = len(RULE_CATALOG)
    failed = len(findings)
    score = round(((total - failed) / total) * 100)
    return {
        "passed": failed == 0,
        "blocking_failed": blocking_failed,
        "score": score,
        "total_rules": total,
        "failed_rules": failed,
        "findings": findings,
        "sarif": {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Laabe Production LLM Guardrails Auditor",
                            "version": "2.40.0",
                            "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        }
                    },
                    "results": sarif_results,
                }
            ],
        },
    }
