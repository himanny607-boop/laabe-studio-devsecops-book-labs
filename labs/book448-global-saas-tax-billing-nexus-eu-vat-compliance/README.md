# Book 448 — Lab #177: Global SaaS Tax & Billing Engineering (US Economic Nexus, EU VAT & Automated Compliance)

Zero-dependency Python 3.11+ companion compliance & billing lab featuring:
- `saas_tax_billing_policy_auditor.py` — 18-rule Global SaaS Tax & Billing static auditor (`GSTB001`–`GSTB018`) + OASIS SARIF 2.1.0 exporter.
- `nexus_vat_and_billing_engine.py` — `UsEconomicNexusThresholdEngine`, `EuVatMossReverseChargeValidator`, and `IntegerMicroCentTaxAndBillingLedger` (exact micro-cent tax & invoice reconciliation).
- `gstb_attestation_ledger_and_gate.py` — `GstbAttestationLedger` (HMAC-SHA256 hash chain + PAN/TIN/Stripe key blocker), 7-signal `GstbDriftMonitor`, and fail-closed `GstbReleaseGate`.
- `test_gstb_suite.py` — **630** offline Python 3.11+ unit tests (`PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v`).
