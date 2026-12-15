# Book 452 — 2027 LLM Inference Margin Engineering Handbook (Lab #179)

Zero-dependency Python 3.11+ companion engineering lab (`630` offline unit tests, OASIS SARIF 2.1.0 exporter, HMAC-SHA256 attestation ledger, 7-signal drift monitor, and fail-closed release gate):

- `llm_margin_policy_auditor.py` — 18-rule static auditor (`LIME001`–`LIME018`) & OASIS SARIF 2.1.0 exporter
- `prompt_cache_batch_routing_engine.py` — `PromptCacheAndPrefixSavingsEngine`, `BatchApiAndTieredModelRouter`, `InferenceGrossMarginMicroCentLedger`
- `lime_attestation_ledger_and_gate.py` — `LimeAttestationLedger`, `LimeDriftMonitor`, `LimeReleaseGate`
- `test_lime_suite.py` — `630` deterministic offline `unittest` cases

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
