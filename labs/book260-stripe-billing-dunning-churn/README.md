# Book260 Zero-Dependency Python Lab — Stripe Subscription Billing, Dunning & Churn Engineering (2027)

Companion zero-dependency Python 3.11+ laboratory for ***2027 Stripe Subscription Billing, Dunning & Churn Engineering: Idempotent Webhooks, Proration State Machines, Smart Retry Recovery & SaaS Revenue Ledger*** by **Laabe Studio**.

## Modules Included

1. **`stripe_billing_security_auditor.py`** — 18-rule (`STR001`–`STR018`) static Stripe webhook, idempotency, proration, and dunning configuration auditor (raw-body HMAC verification, hardcoded secret detection, 300s replay tolerance, `stripe_event_id` deduplication, `Idempotency-Key`, integer-cents enforcement, server-side price catalog, hard-decline stop, 3DS2/SCA & chargeback handlers, `hmac.compare_digest`) with OASIS SARIF 2.1.0 & JSON CLI export.
2. **`webhook_idempotency_proration_engine.py`** — Constant-time HMAC-SHA256 `Stripe-Signature` verifier with rolling-secret & replay-window enforcement, `IdempotentSubscriptionEngine` (duplicate & out-of-order stale-event guard + strict state machine), and exact-second integer-cents `calculate_exact_cent_proration` (zero float drift, tax basis points, downgrade credit balances).
3. **`smart_dunning_churn_engine.py`** — Decline-code triage router (hard-stop vs 3DS2/SCA vs card-update vs payday-aligned smart retries), voluntary cancel-flow deflection engine with anti-abuse protection, integer-cents SaaS MRR/ARR/GRR/NRR cohort ledger, and zero-penny-drift ASC 606 deferred revenue schedule builder.
4. **`test_stripe_billing_dunning_suite.py`** — Complete stdlib-only unit test suite (`235` independent tests, zero hardcoded secrets).

## Quick Run (Zero External Dependencies, Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
PYTHONDONTWRITEBYTECODE=1 python3 -B stripe_billing_security_auditor.py --list-rules
```

## Production Upgrade Path

Need drop-in Stripe webhook workers (FastAPI/Node/Next.js), PostgreSQL idempotency ledger migrations, automated Smart Dunning email sequences, cancel-flow UI components, and daily Balance Transaction reconciliation jobs?
- Upgrade to **`LS-161` ($19)** — *Stripe Subscription Billing, Dunning & Revenue Recovery Engineering Kit* at https://laabe-studio.pages.dev/
