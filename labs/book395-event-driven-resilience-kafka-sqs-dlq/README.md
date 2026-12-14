# Book 395 Companion Lab (Lab #150 🏆 150th Edition): Event-Driven Resilience — Kafka, SQS & Dead-Letter Queue Engineering

Zero-dependency Python 3.11+ engineering lab accompanying **Book 395** (*Event-Driven Resilience: Production Kafka, SQS & Dead-Letter Queue Engineering (2027 Edition)*).

## Modules
- `event_dlq_policy_auditor.py` — 18-rule deterministic policy auditor (`EVDLQ001`–`EVDLQ018`) with OASIS SARIF 2.1.0 output.
- `kafka_sqs_dlq_resilience_engine.py` — `PartitionBackpressurePlanner`, `SqsVisibilityAndDlqCalculator`, and `ConsumerIdempotencyAndReplayEngine`.
- `event_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 `EventAttestationLedger`, 7-signal `EventResilienceDriftMonitor`, and fail-closed `EventResilienceReleaseGate`.
- `test_event_dlq_suite.py` — **630 deterministic offline unit tests** (stdlib `unittest` only).

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
