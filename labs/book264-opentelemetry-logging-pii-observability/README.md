# Book264 Zero-Dependency Python Lab -- OpenTelemetry, Structured Logging & PII-Safe Observability (2027)

Companion zero-dependency Python 3.11+ laboratory for ***2027 OpenTelemetry, Structured Logging & PII-Safe Observability: W3C Trace Context, Collector Pipelines, Zero-Leak Redaction, Tail Sampling & Telemetry FinOps*** by **Laabe Studio**.

## Modules Included

1. **`otel_pii_observability_auditor.py`** -- 18-rule (`OTEL001`-`OTEL018`) static OpenTelemetry Collector & logging pipeline auditor (OTLP TLS, `memory_limiter` ordering, `batch` processor, hardcoded secret scan, PII redaction processor, raw body/header blocking, structured JSON logging, W3C `trace_id`/`span_id` correlation, high-cardinality metric label blocking, tail sampling, mandatory resource attributes, production log level, bounded sending queue, SQL literal sanitization, retention TTL, healthcheck filtering, receiver auth) with readiness grading and OASIS SARIF 2.1.0 & JSON CLI export.
2. **`trace_context_log_correlator.py`** -- W3C `traceparent` parser/validator/child generator, single-line UTC ISO-8601 `StructuredJSONLogger` with automatic trace correlation, span tree critical-path & orphan analyzer, LRU `MetricCardinalityGovernor`, and multi-window SLO burn-rate alert evaluator.
3. **`pii_scrubber_and_sampler_engine.py`** -- Zero-dependency edge PII & secret redaction engine (emails, SSNs, Luhn-verified payment card PANs, JWTs, Bearer/API tokens, phones, IPv4s, sensitive JSON keys, keyed HMAC-SHA256 pseudonymization), deterministic `TailBasedSampler` (100% errors/P99/VIP, healthcheck drop, trace-hash baseline sampling), and telemetry FinOps cost calculator.
4. **`test_otel_pii_observability_suite.py`** -- Complete stdlib-only unit test suite (`240` independent passing tests, zero hardcoded secrets).

## Quick Run (Zero External Dependencies, Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
PYTHONDONTWRITEBYTECODE=1 python3 -B otel_pii_observability_auditor.py --list-rules
```

## Production Upgrade Path

Need turnkey OpenTelemetry Collector gateway YAML blueprints, Grafana Tempo/Loki/Mimir & ClickHouse Terraform stacks, Kubernetes DaemonSet redaction processors, automated PII canary leak alerts, and multi-window SLO dashboards?
- Upgrade to **`LS-165` ($24)** -- *OpenTelemetry, Structured Logging & PII-Safe Observability Starter Kit* at https://laabe-studio.pages.dev/
