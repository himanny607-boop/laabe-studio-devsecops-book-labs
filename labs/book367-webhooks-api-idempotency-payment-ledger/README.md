# Book 367 Companion Lab (Lab #136) — High-Reliability Webhooks, API Idempotency & Payment Ledger Engineering

Zero-dependency Python 3.11+ companion engineering lab for **Book 367**:
*High-Reliability Webhooks, API Idempotency & Payment Ledger Engineering (2027 Edition)*.

## Modules
- `webhook_idempotency_policy_auditor.py` — 18 deterministic Webhook, Idempotency & Payment Ledger rules (`WHLD001`–`WHLD018`) with OASIS SARIF 2.1.0 export.
- `double_entry_ledger_and_outbox_engine.py` — Integer minor-unit Double-Entry Payment Ledger, SHA-256 Idempotency Store with payload-conflict detection, Transactional Outbox Relay with exponential backoff + DLQ quarantine, and Reliability SLA Calculator.
- `webhook_attestation_ledger_and_gate.py` — Append-only HMAC-SHA256 attestation ledger, raw webhook/payment secret leak blocker, 7-signal runtime drift breaker, and CI/CD release gate.
- `test_webhooks_idempotency_ledger_suite.py` — 620 offline unit tests (MIT License, pure stdlib).

## Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
