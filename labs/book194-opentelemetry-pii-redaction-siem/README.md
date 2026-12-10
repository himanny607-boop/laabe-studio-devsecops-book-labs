# OpenTelemetry Observability, PII Redaction & SIEM Security Audit Suite

Zero-dependency Python 3.11+ deterministic audit suite accompanying **Book194_EN: OpenTelemetry Observability, PII Redaction & SIEM Engineering**.

## Modules

- `otel_pii_redaction_auditor.py` — 20 deterministic rules (`OTELPII-001`–`OTELPII-020`) aligned with **LS-111 (`OpenTelemetryPIIAndLogRedactionGuard Pro`)** and **`tool_231`**. Audits OTel Collector pipelines, OTLP TLS/mTLS, `memory_limiter`/`redaction`/`batch` processors, Luhn PANs, US SSNs, JWT/Bearer tokens, cloud credentials, HMAC-SHA256 pseudonymization, W3C baggage, SQL literal capture, GenAI prompts, and metric cardinality.
- `siem_pipeline_auditor.py` — 20 deterministic rules (`SIEMENG-001`–`SIEMENG-020`) aligned with **`tool_236`** and **LS-100 (`$699`)**. Audits OCSF/ECS normalization, UTC RFC3339 timestamps, CRLF/ANSI/JSON-smuggling log-injection sanitization, DLQ, WORM S3 Object Lock Compliance Mode, retention floors, CMK encryption, RBAC, multi-tenant isolation, detection coverage/dedup/CI tests, FinOps caps, and hash-chaining.
- `unified_otel_siem_sarif_gate.py` — 5 cross-signal toxicity escalation rules (`OBSSEC-001`–`OBSSEC-005`), deterministic risk score (`0`–`100`), OASIS SARIF 2.1.0 report generator, and CI/CD CLI gate (`0` pass, `2` fail).
- `test_otel_siem_security_suite.py` — Comprehensive `unittest` verification suite (`>= 170` independent tests).

## Quickstart (Zero Bytecode)

Run the full unit test suite without writing `__pycache__` or `.pyc` files:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_otel_siem_security_suite.py
```

Run the unified CI/CD SARIF 2.1.0 gate against JSON configuration bundles:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_otel_siem_sarif_gate.py \
  --otel-config otel_collector.json \
  --siem-config siem_pipeline.json \
  --telemetry-samples telemetry_canaries.json \
  --sarif report.sarif \
  --json-out summary.json \
  --fail-on HIGH
```

Exit codes:
- `0`: All findings are below `--fail-on` threshold.
- `2`: One or more findings meet or exceed `--fail-on` threshold (`CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`).
