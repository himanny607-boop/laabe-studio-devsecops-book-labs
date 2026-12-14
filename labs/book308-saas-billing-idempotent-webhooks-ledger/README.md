# Book308 Companion Lab (Lab #107) -- SaaS Billing Engineering: Idempotent Webhooks & Ledger Reconciliation

Zero-dependency Python 3.11+ companion laboratory for **Book308: 2027 SaaS Billing Engineering: Idempotent Webhooks & Ledger Reconciliation** (Laabe Studio).

## Modules

1. `saas_billing_webhook_auditor.py` -- 18 deterministic static audit rules (`SBE001`-`SBE018`), readiness scorecard, and OASIS SARIF 2.1.0 exporter.
2. `idempotent_webhook_and_subscription_engine.py` -- Constant-time HMAC-SHA256 webhook signature & replay-window verifier, durable idempotency store, monotonic event version guard, DLQ router, deterministic integer-cent proration calculator, and subscription/dunning state machine.
3. `double_entry_ledger_and_reconciliation_engine.py` -- Append-only double-entry ledger with per-currency debit==credit invariants, credit-note refunds, dispute reserve holds, penny-exact deferred revenue schedules, daily zero-variance PSP settlement reconciler, and HMAC-SHA256 audit chain.
4. `test_saas_billing_engineering_lab_suite.py` -- **330 independent zero-dependency unit tests (100% PASS)**.

## Run Tests (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Upgrade

Accelerate production billing architecture with **LS-196 ($24)** (*SaaS Billing Engineering: Idempotent Webhooks & Ledger Reconciliation Pro Kit*) at <https://laabe-studio.pages.dev/>.
