# Book 415 Companion Lab (#160): Usage-Based AI & SaaS Billing Architecture (Metering, Ledger Integrity & NRR Engineering)

Zero-dependency Python 3.11+ engineering lab accompanying *2027 Usage-Based AI & SaaS Billing Architecture Handbook: Metering, Ledger Integrity & NRR Engineering* (`Book415`).

## Modules
- `billing_policy_auditor.py` — 18-rule Usage-Based AI & SaaS Billing static auditor (`BILL001`–`BILL018`) + OASIS SARIF 2.1.0 exporter.
- `billing_metering_nrr_engine.py` — `TokenMeteringAggregator`, `DoubleEntryBillingLedger`, and `NrrCohortExpansionCalculator`.
- `billing_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 rating & invoice audit ledger, secret-leak guard, 7-signal billing drift breaker, and fail-closed release gate.
- `test_billing_architecture_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
