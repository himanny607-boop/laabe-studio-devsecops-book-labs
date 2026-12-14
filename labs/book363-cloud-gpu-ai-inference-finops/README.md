# Book 363 Companion Lab (Lab #134) — Cloud GPU & AI Inference FinOps

Zero-dependency Python 3.11+ companion engineering lab for **Book 363**:
*Cloud GPU & AI Inference FinOps: Slashing LLM Serving Costs by 60% (2027 Edition)*.

## Modules
- `gpu_finops_policy_auditor.py` — 18 deterministic Cloud GPU & AI Inference FinOps rules (`GPUF001`–`GPUF018`) with OASIS SARIF 2.1.0 export.
- `inference_cost_and_kv_engine.py` — GQA-aware GPU VRAM & PagedAttention KV-cache capacity planner, Tiered Multi-Model + Prefix/Semantic Cache ROI router, and Spot/Reserved/On-Demand GPU fleet arbitrage calculator.
- `finops_attestation_ledger_and_gate.py` — Append-only HMAC-SHA256 FinOps attestation ledger, raw cloud/LLM credential leak blocker, 7-signal runtime inference cost/latency drift breaker, and CI/CD release gate.
- `test_gpu_inference_finops_suite.py` — 576 offline unit tests (MIT License, pure stdlib).

## Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
