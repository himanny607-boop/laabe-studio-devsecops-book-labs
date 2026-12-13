# Book249 Zero-Dependency Python Lab — Multi-PSP Revenue Engineering (2027)

Companion zero-dependency Python 3.11+ laboratory for ***Multi-PSP Revenue Engineering 2027: Stripe, Paddle & Polar.sh Webhooks, Idempotency, and Audit-Grade Ledgers*** by **Laabe Studio**.

## Modules Included

1. **`multipsps_webhook_verifier.py`** — Constant-time HMAC-SHA256 webhook verification & key-rotation engine for **Stripe**, **Paddle**, and **Polar.sh (Standard Webhooks)**, normalizing payloads into strict `Decimal` `CanonicalRevenueEvent` objects.
2. **`idempotent_entitlement_state_machine.py`** — Exactly-once deduplication inbox with payload-hash conflict detection, monotonic out-of-order watermarking, subscription grace-period state machine, and capped exponential backoff planner.
3. **`audit_grade_revenue_ledger.py`** — SHA-256 hash-chained Double-Entry `Decimal` General Ledger, MoR vs Direct tax routing, cent-exact ASC 606 deferred revenue schedules, 3-way PSP payout reconciliation, and OASIS SARIF 2.1.0 compliance export.
4. **`test_multipsps_revenue_suite.py`** — Complete stdlib-only unit test suite (`218` independent tests, zero hardcoded secrets).

## Quick Run (Zero External Dependencies, Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
PYTHONDONTWRITEBYTECODE=1 python3 -B audit_grade_revenue_ledger.py --list-rules
```

## Production Upgrade Path

Need turnkey Stripe + Paddle + Polar.sh production webhook routers, PostgreSQL idempotent inbox & double-entry ledger DDL migrations, automated payout reconciliation CLI, and tax-ready CSV/SARIF exporters?
- Upgrade to **`LS-153` ($24)** — *Multi-PSP Revenue Engineering & Audit-Grade Ledger Pro Kit* at https://laabe-studio.pages.dev/
