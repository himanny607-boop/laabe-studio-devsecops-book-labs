# Book303 Companion Lab -- 2027 Production LLM Security: PII Redaction & Jailbreak Guardrails

Zero-dependency Python 3.11+ laboratory accompanying **Book 303** (*2027 Production LLM Security: PII Redaction & Jailbreak Guardrails*) by **Laabe Studio** (Lab #104 in `laabe-studio-devsecops-book-labs` `v2.21.0`).

## Modules

1. `llm_security_guardrails_auditor.py` -- 18-rule static LLM gateway, prompt-template, RAG, and agent-tool security auditor (`LLG001`--`LLG018`), 0--100 readiness scorecard (A--F + CI release gate), and OASIS SARIF 2.1.0 report exporter.
2. `pii_redaction_and_token_vault_engine.py` -- `DeterministicPIIRedactor` (Email, US SSN, Luhn-verified credit cards, IBAN, phone, IPv4, JWT, AWS/API keys with `mask`, `hash_pseudonym`, and `vault_token` modes), `EphemeralTokenVault` (tenant/session-isolated deterministic HMAC-SHA256 vault with TTL expiry and authorized rehydration), `StructuredPayloadScrubber` (recursive JSON/chat payload scrubbing), and `CanaryAndExfiltrationDetector` (system-prompt canary verification plus Base64/Hex/zero-width obfuscation decoding).
3. `jailbreak_defense_and_tool_sandbox_engine.py` -- `JailbreakAndInjectionClassifier` (multi-layer prompt-injection, role-play DAN, delimiter-escape, obfuscated payload, and indirect RAG-poisoning classifier returning 0--100 risk score and fail-closed `ALLOW`/`CHALLENGE`/`BLOCK` verdict), `RAGTenantIsolationBoundary` (tenant/clearance/ACL enforcement and chunk quarantine), `AgentToolSandboxGovernor` (tool allowlist, schema bounds, SSRF/IMDS `169.254.169.254` firewall, HITL approval tokens, and per-session call budget), `GuardrailCircuitBreaker` (fail-closed timeout/error breaker), and `GuardrailDecisionLedger` (HMAC-SHA256 tamper-evident audit chain).
4. `test_llm_security_guardrails_lab_suite.py` -- **328** independent zero-dependency `unittest` verification cases.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Upgrade

Upgrade to **`LS-192` ($29)** (*Production LLM Security: PII Redaction & Jailbreak Guardrails Pro Kit*) for production gateway middleware templates, PII redaction policy packs, red-team prompt regression corpora, GitHub Actions SARIF workflows, and commercial team licensing: https://laabe-studio.pages.dev/
