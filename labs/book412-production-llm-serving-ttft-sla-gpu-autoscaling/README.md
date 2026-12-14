# Book 412 Companion Lab (#159): Production LLM Serving Architecture (TTFT Latency SLAs & GPU Autoscaling)

Zero-dependency Python 3.11+ engineering lab accompanying *Production LLM Serving Architecture: TTFT Latency SLAs & GPU Autoscaling (2027 Edition)* (`Book412`).

## Modules
- `llm_serving_policy_auditor.py` — 18-rule static LLM inference serving auditor (`LLMS001`–`LLMS018`) + OASIS SARIF 2.1.0 exporter.
- `llm_serving_ttft_gpu_engine.py` — `TtftLatencyBudgetPlanner`, `KvCacheMemoryCapacityEngine`, and `GpuAutoscalingQueueController`.
- `llm_serving_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 serving topology ledger, secret-leak guard, 7-signal SLA drift breaker, and fail-closed release gate.
- `test_llm_serving_architecture_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
