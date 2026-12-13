# Book263 Zero-Dependency Python Lab -- LLM Evaluation, Regression Testing & Hallucination Guardrails (2027)

Companion zero-dependency Python 3.11+ laboratory for ***2027 LLM Evaluation, Regression Testing & Hallucination Guardrails: Golden Datasets, Deterministic CI Quality Gates, Claim Grounding & Production AI Reliability*** by **Laabe Studio**.

## Modules Included

1. **`llm_eval_guardrails_auditor.py`** -- 18-rule (`LLM001`-`LLM018`) static LLM prompt, RAG, and evaluation pipeline auditor (pinned model snapshots, `temperature=0`, explicit `seed`, secret detection, role separation, `max_tokens`, timeouts, strict JSON Schema, RAG grounding/abstention, citation enforcement, injection shield, PII pre-redaction, dataset floor, CI gates, token budgets, zero `eval/exec`, fallback policies, prompt versioning) with readiness grading and OASIS SARIF 2.1.0 & JSON CLI export.
2. **`regression_eval_harness.py`** -- Deterministic CI evaluation harness supporting `exact`, `contains`, `regex`, `json_schema`, weighted `rubric`, and `citation` graders, P95 latency & completion-token SLA checks, Wilson 95% lower confidence bounds, and baseline vs. candidate slice-level regression diffing.
3. **`hallucination_guardrail_engine.py`** -- Zero-dependency runtime guardrail engine implementing prompt-injection pattern scanning, system-prompt canary leakage detection, atomic claim extraction, claim-to-context lexical & numeric entailment verification, fabricated citation rejection, calibrated abstention, and per-tenant token budget circuit breakers.
4. **`test_llm_eval_guardrails_suite.py`** -- Complete stdlib-only unit test suite (`240` independent passing tests, zero hardcoded secrets).

## Quick Run (Zero External Dependencies, Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
PYTHONDONTWRITEBYTECODE=1 python3 -B llm_eval_guardrails_auditor.py --list-rules
```

## Production Upgrade Path

Need ready-to-deploy GitHub Actions LLM regression workflows, multi-provider pinned eval runners, curated adversarial red-team golden datasets, automated claim-verification middleware, and FinOps token-budget dashboards?
- Upgrade to **`LS-163` ($19)** -- *LLM Evaluation, Regression Testing & Hallucination Guardrails Starter Kit* at https://laabe-studio.pages.dev/
