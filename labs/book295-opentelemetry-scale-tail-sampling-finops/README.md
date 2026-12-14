# Book295 Companion Lab — 2027 OpenTelemetry at Scale: Tail Sampling, Cardinality & FinOps

🏆 **100th Open-Source Engineering Book Lab Milestone** (`laabe-studio-devsecops-book-labs` `v2.19.0`)

Zero-dependency Python 3.11+ laboratory accompanying **Book 295** (*2027 OpenTelemetry at Scale: Tail Sampling, Cardinality & FinOps*) by **Laabe Studio**.

## Modules

1. `otel_scale_finops_auditor.py` — 18-rule static OpenTelemetry Collector & FinOps pipeline auditor (`OTL001`–`OTL018`), 0–100 readiness scorecard (A–F + CI release gate), and OASIS SARIF 2.1.0 exporter.
2. `tail_sampling_and_cardinality_engine.py` — `ConsistentHashTraceRouter` (SHA-256 virtual-node ring routing by `trace_id`), `CompositeTailSamplingEngine` (100% error/slow/VIP retention + deterministic baseline sampling + memory-pressure shedding), `MetricCardinalityGovernor` (high-cardinality key/value blocking + bounded `__overflow__` bucketing + Cartesian explosion estimator), and `CollectorMemoryBackpressureGovernor` (`memory_limiter` soft/hard/queue spill state machine).
3. `telemetry_finops_and_pii_engine.py` — `TelemetryPIIRedactor` (Luhn PAN, SSN, Email, JWT, Bearer/API-key scrubbing, length/count caps & keyed HMAC-SHA256 pseudonymization), `ObservabilityFinOpsCalculator` (exact trace/log/metric/egress unit economics, tail-sampling ROI, 80%/100% USD budget circuit breakers & `$0.00`-drift penny-exact showback), `SLOBurnRateEngine` (tail-sampled weighted error reconstruction & multi-window burn-rate alerts), and `TelemetryAuditChain` (HMAC-SHA256 tamper-evident governance ledger).
4. `test_otel_scale_finops_lab_suite.py` — **310** independent zero-dependency `unittest` verification cases.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Upgrade

Upgrade to **`LS-186` ($29)** (*OpenTelemetry at Scale: Tail Sampling, Cardinality & FinOps Pro Kit*) for production Helm/Collector gateway packs, multi-tenant FinOps dashboards, and commercial team licensing: https://laabe-studio.pages.dev/
