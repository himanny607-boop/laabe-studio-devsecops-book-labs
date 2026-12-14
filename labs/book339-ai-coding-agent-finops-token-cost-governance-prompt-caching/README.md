# Book 339 Companion Lab (Lab #122) -- 2027 AI Coding Agent FinOps, Token Cost Governance & Prompt Caching

Zero-dependency Python 3.11+ MIT-licensed FinOps engineering lab accompanying **Book 339** (*2027 AI Coding Agent FinOps, Token Cost Governance & Prompt Caching*) and commercial pro kit **`LS-219 ($29)`**.

## Modules Included

1. **`agent_finops_governance_auditor.py`** -- 18 deterministic audit rules (`AFIN001`-`AFIN018`) governing hard per-session USD/token ceilings, team daily/monthly quotas with fail-closed hard stops, prompt-cache prefix pinning (`>=1024` tokens), dynamic cache-buster elimination (timestamps/UUIDs/nonces), cache hit-ratio SLO (`>=0.70`) and TTL (`>=300s`), runaway tool-call and identical-error retry circuit-breakers, multi-tier model routing (`mini`/`standard`/`frontier`), context compaction ceilings, lockfile/binary ingestion guards, parallel subagent concurrency and parent budget inheritance, CI headless PR cost/timeout ceilings, mandatory FinOps chargeback attribution tags, HTTPS burn-rate webhooks, batch shadow-billing dry-run gates, tool-output deduplication caching, zero-leakage telemetry, and tamper-evident HMAC-SHA256 billing ledger retention with native **OASIS SARIF 2.1.0** export.
2. **`token_cost_and_prompt_cache_engine.py`** -- Pure stdlib `ModelPricingTier` catalog (`mini`/`standard`/`frontier`), `PromptPrefixFingerprint` cache-buster detector, `PromptCacheSimulator` (exact baseline vs cached USD cost, hit ratio, savings %, break-even turns), and `TieredModelRouter` with budget-aware downgrade protection.
3. **`budget_circuit_breaker_and_finops_ledger.py`** -- Pure stdlib fail-closed `AgentBudgetCircuitBreaker` (`CLOSED -> WARN -> OPEN`, subagent budget inheritance) and tamper-evident HMAC-SHA256 `FinOpsChargebackLedger` with API-key/secret leakage rejection and cost-center rollups.
4. **`test_agent_finops_token_governance_lab_suite.py`** -- **480 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Commercial Upgrade

Upgrade to **`LS-219 ($29)`** (*AI Coding Agent Token Cost Governor, Prompt-Cache FinOps & Budget Circuit-Breaker Kit*, 26-rule Py+TS CLI + offline HTML ROI workbench) at https://laabe-studio.pages.dev/.
