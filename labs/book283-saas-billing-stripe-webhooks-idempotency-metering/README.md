# Book283 Companion Code Lab -- 2027 SaaS Billing Engineering: Stripe Webhooks, Idempotency & Metering

> **Book:** *2027 SaaS Billing Engineering: Stripe Webhooks, Idempotency & Metering* (Laabe Studio / QuanTong Master Inc.)
> **Runtime:** Python 3.11+ (100% Standard Library · 0 Third-Party Dependencies · 0 Network Calls · 0 `.pyc` Artifacts)
> **Test Suite:** `275` Independent Unit Tests (`100% PASS`)
> **Turnkey Pro Upgrade:** **`LS-179 ($29)`** -> https://laabe-studio.pages.dev/

## Modules Included

1. **`saas_billing_security_auditor.py`** -- 18-rule deterministic static SaaS billing auditor (`SBE001`–`SBE018`) inspecting Stripe HMAC-SHA256 webhook verification, replay-window tolerances (`<= 300s`), `Idempotency-Key` enforcement, integer minor-unit monetary math, `event.id` deduplication, async webhook queues, hardcoded live keys (`sk_live_`/`whsec_`), usage-metering dedup IDs, out-of-order state guards, dunning grace windows, zero-decimal currencies (JPY/KRW), double-entry ledger balance invariants, deterministic proration, usage spend-cap circuit breakers, tax/MRR separation, HTTPS endpoints, DLQ backfill, and tamper-evident audit trails. Exports JSON scorecards and OASIS **SARIF 2.1.0**.
2. **`stripe_webhook_idempotency_engine.py`** -- Real `Stripe-Signature` HMAC-SHA256 builder/verifier with replay-window and constant-time compare, `IdempotencyKeyStore` with HTTP 422 payload-mismatch rejection, `WebhookEventDeduplicator`, monotonic `SubscriptionStateMachine` with grace-period entitlement windows, and `DoubleEntryBillingLedger` with HMAC-SHA256 audit chain verification.
3. **`usage_metering_proration_engine.py`** -- ISO-4217 zero-decimal currency converter, `UsageMeteringAggregator` (`SUM`/`MAX`/`LAST`), graduated & volume tiered usage pricer with spend-cap breakers, second-granularity `ROUND_HALF_EVEN` mid-cycle proration engine, soft-vs-hard decline dunning scheduler, and Net MRR calculator excluding pass-through tax.
4. **`test_saas_billing_lab_suite.py`** -- `275` zero-dependency `unittest` verification cases covering all 18 rules, SARIF 2.1.0 output, HMAC webhook signing, idempotency replay/conflicts, state machine ordering, double-entry ledger invariants, metering, proration, and dunning.

## Quick Run (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
