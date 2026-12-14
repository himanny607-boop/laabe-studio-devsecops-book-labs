# Book 380 Companion Lab (Lab #143) — Production LLM Guardrails: Defeating Hallucinations, PII Leaks & Prompt Drift

Companion open-source MIT lab for **Book 380**: *Production LLM Guardrails: Defeating Hallucinations, PII Leaks & Prompt Drift (2027 Edition)*.

## Modules
- `llm_guardrails_policy_auditor.py`: 18-rule static LLM Guardrails policy auditor (`LLMG001`–`LLMG018`) with OASIS SARIF 2.1.0 output.
- `hallucination_pii_drift_engine.py`: `GroundednessClaimVerifier`, `PiiRedactionAndCanaryEngine`, and `PromptDriftAndEvalEvaluator`.
- `llm_guardrail_attestation_ledger_and_gate.py`: Tamper-evident `LlmGuardrailAttestationLedger`, API key/PII scanner, 7-signal `LlmGuardrailDriftMonitor`, and `LlmGuardrailReleaseGate`.
- `test_llm_guardrails_suite.py`: **625 offline Python 3.11+ unit tests** (zero third-party dependencies).

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
