# Stripe PCI Webhooks, Supabase RLS & Firebase Security — Zero-Dependency Python 3.11+ Companion Suite

This directory contains the complete, zero-dependency Python 3.11+ static auditing, cryptographic verification, cross-plane kill-chain correlation, and OASIS SARIF 2.1.0 CI/CD merge gate suite accompanying ***Stripe PCI Webhooks, Supabase RLS & Firebase Security*** (`Book226_EN`).

- **Runtime Purity**: 100% Python 3 standard library (`pip` not required, air-gapped CI ready).
- **Zero Bytecode Footprint**: Designed to execute cleanly under `PYTHONDONTWRITEBYTECODE=1 python3 -B` (`PYC_COUNT = 0`).
- **Rule Coverage**: **51 OASIS SARIF 2.1.0 Deterministic Rules** (45 single-plane rules + 6 cross-plane payment-to-BaaS kill-chain correlators).
- **Ecosystem Alignment**:
  - **`LS-133`** — Stripe Webhook, Idempotency & PCI-DSS 4.0 Payment Security Guard Pro (Zero-Dep Audit CLI) & free evaluator **`tool_293`**
  - **`LS-135`** — Supabase PostgreSQL RLS & Firebase Firestore/Storage Multi-Tenant Security Guard Pro (Zero-Dep Audit CLI) & free evaluator **`tool_295`**
  - **`LS-130 ($999)`** — 1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault

---

## Module Architecture

| Module | Pillar | Rules | Capabilities | Alignment |
|---|---|---|---|---|
| `stripe_pci_webhook_auditor.py` | Pillar I: Stripe & PCI-DSS 4.0 | `STR-001`..`STR-015` (15) | Python AST & JS/TS/HTML/Config auditor + real zero-dep `Stripe-Signature` HMAC-SHA256 constant-time verifier, replay tolerance guard & `IdempotentEventLedger` | `LS-133` / `tool_293` |
| `supabase_rls_postgres_auditor.py` | Pillar II: Supabase PostgreSQL RLS | `SUP-001`..`SUP-015` (15) | PostgreSQL SQL RLS parser (`ENABLE`/`FORCE`, `USING`/`WITH CHECK`, `user_metadata`, `SECURITY DEFINER` `search_path`, `security_invoker` views), Storage, Realtime, `config.toml` & frontend `service_role` leak scanner | `LS-135` / `tool_295` |
| `firebase_rules_baas_auditor.py` | Pillar III: Firebase Rules & BaaS | `FBX-001`..`FBX-015` (15) | Brace-matched `firestore.rules` & `storage.rules` engine, `database.rules.json` walker, `firebase.json` header auditor, Cloud Functions `enforceAppCheck` / `verifyIdToken` & Admin SDK key scanner | `LS-135` / `tool_295` |
| `unified_payment_baas_sarif_gate.py` | Pillar IV: Cross-Plane Correlator & Gate | `PAY-KC01`..`PAY-KC06` (6) + 45 = **51 SARIF IDs** | Multi-plane boolean kill-chain correlation, OASIS SARIF 2.1.0 report emission, fail-closed CI/CD gate (`exit 0` / `exit 2`) | `LS-130 ($999)` |
| `test_payment_baas_security_suite.py` | Verification Suite | **225+ `test_*` unit tests** | Positive & negative rule tests, real HMAC-SHA256 cryptographic & replay tests, SQL/Rules parser edge cases, kill-chains, SARIF 2.1.0 schema, CLI exit codes, AST stdlib purity & zero-bytecode checks | Full Suite |

---

## Quickstart CLI Commands

### 1. Run the Full Deterministic Verification Suite (`PYC_COUNT = 0`)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_payment_baas_security_suite.py
```

### 2. Run the Unified Fail-Closed CI/CD SARIF 2.1.0 Gate

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_payment_baas_sarif_gate.py \
  /path/to/saas-monorepo \
  --fail-on HIGH \
  --sarif-out reports/payment-baas-audit.sarif
```

- **Exit Code `0` (`PASSED`)**: Zero single-plane findings `>= --fail-on` AND zero active `PAY-KC01..PAY-KC06` kill-chains.
- **Exit Code `2` (`BLOCKED`)**: Any blocking finding, any active cross-plane kill-chain (unless `--allow-kill-chains` is set), or invalid target path.

### 3. Run Individual Pillar Auditors

```bash
# Pillar I: Stripe Webhook & PCI-DSS 4.0 (LS-133 / tool_293)
PYTHONDONTWRITEBYTECODE=1 python3 -B stripe_pci_webhook_auditor.py ./services/billing --fail-on HIGH --json

# Pillar II: Supabase PostgreSQL RLS & Storage (LS-135 / tool_295)
PYTHONDONTWRITEBYTECODE=1 python3 -B supabase_rls_postgres_auditor.py ./supabase --fail-on HIGH --json

# Pillar III: Firebase Firestore, Storage & Functions (LS-135 / tool_295)
PYTHONDONTWRITEBYTECODE=1 python3 -B firebase_rules_baas_auditor.py ./firebase --fail-on HIGH --json
```

### 4. Use the Built-In Zero-Dependency Stripe-Signature Cryptographic Verifier

```python
from stripe_pci_webhook_auditor import (
    IdempotentEventLedger,
    verify_stripe_webhook_signature,
)

verification = verify_stripe_webhook_signature(
    raw_payload=raw_request_bytes,
    sig_header=request_headers["Stripe-Signature"],
    secrets=[current_whsec, previous_whsec_during_rotation],
    tolerance_seconds=300,
)
ledger = IdempotentEventLedger()
status = ledger.claim_event(event["id"], raw_request_bytes)
```

---

## Complete 51-Rule Catalog & Compliance Matrix

### Pillar I — Stripe PCI-DSS 4.0 & Webhook Rules (`STR-001`..`STR-015`)

| Rule ID | Severity | CWE | PCI-DSS 4.0 | OWASP API Top 10 | Summary |
|---|---|---|---|---|---|
| `STR-001` | CRITICAL | CWE-345 | Req 6.2.4 / 6.5.1 | API2 / API8 | Missing `Stripe-Signature` HMAC verification or JSON parsed before raw-body verification |
| `STR-002` | HIGH | CWE-208 | Req 6.2.4 / 4.2.1 | API2 | Non-constant-time webhook signature comparison (`==` instead of `hmac.compare_digest`) |
| `STR-003` | HIGH | CWE-294 | Req 6.2.4 | API2 | Missing, disabled, or `> 300s` webhook timestamp replay tolerance window |
| `STR-004` | CRITICAL | CWE-841 | Req 6.2.4 / 10.2 | API6 | Missing `event.id` idempotency deduplication ledger in webhook handler |
| `STR-005` | CRITICAL | CWE-798 | Req 3.5.1 / 8.6.2 | API2 | Hardcoded Stripe live/restricted/webhook signing secret (`sk_live_`, `rk_live_`, `whsec_`) |
| `STR-006` | CRITICAL | CWE-639 | Req 6.2.4 | API6 / API3 | Client-controlled price, amount, currency, or plan passed directly to Stripe |
| `STR-007` | HIGH | CWE-362 | Req 6.2.4 | API6 | Missing `Idempotency-Key` on mutating charge/refund/payout/transfer API call |
| `STR-008` | CRITICAL | CWE-312 | Req 3.3.1 / 3.5.1 | API3 | Plaintext PAN/CVV storage, logging, or raw card handling breaking SAQ-A scope |
| `STR-009` | HIGH | CWE-353 | Req 6.4.3 / 11.6.1 | API8 | Payment page missing SRI `integrity=` or strict CSP script authorization |
| `STR-010` | CRITICAL | CWE-840 | Req 6.2.4 | API6 | Fulfilling `checkout.session.completed` without checking `payment_status == 'paid'` |
| `STR-011` | MEDIUM | CWE-285 | Req 6.2.4 | API5 / API8 | Missing explicit Stripe webhook `event.type` allowlist |
| `STR-012` | HIGH | CWE-319 | Req 4.2.1 | API8 | Plaintext `http://` webhook URL or disabled TLS certificate verification |
| `STR-013` | MEDIUM | CWE-324 | Req 3.6.1 / 8.6.3 | API2 | Missing dual-secret webhook rotation support or rotation period `> 90` days |
| `STR-014` | HIGH | CWE-840 | Req 6.2.4 / 10.2 | API5 / API6 | Unguarded refund endpoint or missing dispute/refund/cancellation entitlement revocation |
| `STR-015` | MEDIUM | CWE-601 | Req 6.2.4 / 6.4.1 | API8 | Wildcard CORS with credentials or client-controlled checkout redirect URL |

### Pillar II — Supabase PostgreSQL RLS & Edge Rules (`SUP-001`..`SUP-015`)

| Rule ID | Severity | CWE | PCI-DSS 4.0 | OWASP API Top 10 | Summary |
|---|---|---|---|---|---|
| `SUP-001` | CRITICAL | CWE-284 | Req 7.2.1 / 7.2.2 | API1 / API5 | Public schema table missing `ENABLE ROW LEVEL SECURITY` |
| `SUP-002` | HIGH | CWE-269 | Req 7.2.2 | API1 | Sensitive multi-tenant/billing table missing `FORCE ROW LEVEL SECURITY` |
| `SUP-003` | CRITICAL | CWE-863 | Req 7.2.1 | API1 | Permissive RLS policy with `USING (true)` or `WITH CHECK (true)` |
| `SUP-004` | CRITICAL | CWE-290 | Req 7.2.2 / 8.2 | API2 / API5 | Policy trusts attacker-mutable `user_metadata` / `raw_user_meta_data` |
| `SUP-005` | CRITICAL | CWE-426 | Req 6.2.4 / 7.2.2 | API5 | `SECURITY DEFINER` function missing explicit `SET search_path = ''` |
| `SUP-006` | HIGH | CWE-276 | Req 7.2.1 | API5 | Over-privileged `GRANT` (`WRITE`/`ALL`/sensitive `SELECT`) to `anon` or `PUBLIC` |
| `SUP-007` | CRITICAL | CWE-798 | Req 3.5.1 / 8.6.2 | API2 | `SUPABASE_SERVICE_ROLE_KEY` or `service_role` JWT exposed in frontend/client code |
| `SUP-008` | HIGH | CWE-639 | Req 7.2.1 | API1 / API3 | `FOR UPDATE` RLS policy missing `WITH CHECK` (cross-tenant `tenant_id` reassignment) |
| `SUP-009` | HIGH | CWE-284 | Req 7.2.1 | API1 | Sensitive Storage bucket `public = true` or policy missing folder prefix ownership |
| `SUP-010` | CRITICAL | CWE-284 | Req 7.2.1 / 7.2.2 | API1 | Public PostgreSQL `CREATE VIEW` missing `WITH (security_invoker = true)` |
| `SUP-011` | HIGH | CWE-287 | Req 7.2.1 / 8.2 | API2 | RLS policy targets `TO public` without `TO authenticated` or `auth.uid() IS NOT NULL` |
| `SUP-012` | MEDIUM | CWE-200 | Req 7.2.1 | API1 / API3 | Sensitive table in `supabase_realtime` or broadcast channel without `private: true` |
| `SUP-013` | MEDIUM | CWE-770 | Req 6.4.1 / 7.2.1 | API4 / API8 | PostgREST `max_rows > 1000`, exposed internal schema, or `verify_jwt = false` on Edge Function |
| `SUP-014` | HIGH | CWE-89 | Req 6.2.4 | API8 | Dynamic SQL concatenation in PL/pgSQL `EXECUTE` or Edge Function query |
| `SUP-015` | MEDIUM | CWE-287 | Req 8.3.6 | API2 | Weak GoTrue Auth config (disabled confirmations, password `< 12`, open redirect URL) |

### Pillar III — Firebase Firestore, Storage & BaaS Rules (`FBX-001`..`FBX-015`)

| Rule ID | Severity | CWE | PCI-DSS 4.0 | OWASP API Top 10 | Summary |
|---|---|---|---|---|---|
| `FBX-001` | CRITICAL | CWE-284 | Req 7.2.1 | API1 / API5 | Open `if true` rule or far-future test-mode timestamp expiry |
| `FBX-002` | CRITICAL | CWE-639 | Req 7.2.1 / 7.2.2 | API1 | `if request.auth != null` without tenantId or owner UID check |
| `FBX-003` | HIGH | CWE-200 | Req 7.2.1 | API1 / API4 | Unscoped Firestore `list`/collection `read` without tenant filter & `request.query.limit` |
| `FBX-004` | CRITICAL | CWE-915 | Req 6.2.4 / 7.2.2 | API3 / API5 | Missing `request.resource.data` field allowlist/immutability (`role`, `subscriptionTier`) |
| `FBX-005` | HIGH | CWE-287 | Req 8.2 | API2 | Missing `request.auth.token.email_verified == true` on sensitive billing/org rules |
| `FBX-006` | HIGH | CWE-434 | Req 6.2.4 | API4 / API8 | Cloud Storage write rule missing `request.resource.size` and `contentType` allowlist |
| `FBX-007` | MEDIUM | CWE-693 | Req 6.4.1 | API8 | Missing `rules_version = '2';` header in `.rules` file |
| `FBX-008` | CRITICAL | CWE-798 | Req 3.5.1 / 8.6.2 | API2 | Exposed Firebase Admin SDK service-account private key JSON/PEM |
| `FBX-009` | HIGH | CWE-345 | Req 6.4.1 | API2 / API6 | Callable Cloud Function (`onCall`) missing `enforceAppCheck: true` |
| `FBX-010` | CRITICAL | CWE-284 | Req 7.2.1 | API1 | Insecure Realtime Database `.read: true` / `.write: true` / unscoped `auth != null` |
| `FBX-011` | HIGH | CWE-863 | Req 7.2.1 | API5 | Permissive recursive wildcard `{document=**}` / `{allPaths=**}` shadowing narrower rules |
| `FBX-012` | HIGH | CWE-306 | Req 7.2.2 / 8.2 | API2 / API5 | Unverified `setCustomUserClaims` or HTTP `onRequest` billing mutation without `verifyIdToken()` |
| `FBX-013` | MEDIUM | CWE-639 | Req 7.2.1 | API1 | Cloud Storage path missing `{tenantId}` / `{userId}` namespace parameter |
| `FBX-014` | MEDIUM | CWE-778 | Req 10.3.2 / 10.3.4 | API10 | Audit logs / billing events / invoices collection allows client mutations |
| `FBX-015` | MEDIUM | CWE-693 | Req 6.4.3 / 11.6.1 | API8 | `firebase.json` Hosting missing CSP, HSTS, or `X-Content-Type-Options` headers |

### Pillar IV — Cross-Plane Kill-Chain Correlators (`PAY-KC01`..`PAY-KC06`)

| Chain ID | Severity | Correlated Clauses | Attack Path Stopped |
|---|---|---|---|
| `PAY-KC01` | CRITICAL | (`STR-001/002/003/004`) AND (`SUP-001/003/004/008`) | Forged/Replayed Stripe Webhook → Supabase Entitlement Escalation & Cross-Tenant Takeover |
| `PAY-KC02` | CRITICAL | (`STR-006/010/014`) AND (`FBX-002/004/012`) | Client Price Tampering / Unpaid Checkout → Firebase Privilege Escalation |
| `PAY-KC03` | CRITICAL | (`STR-005/008/009`) AND (`SUP-007/FBX-008`) | PCI-DSS 4.0 Key/Skimming Leak → Full BaaS Service-Role / Admin SDK Takeover |
| `PAY-KC04` | CRITICAL | (`SUP-001/005/006/010`) AND (`SUP-009/SUP-007/STR-008`) | Supabase RLS/View/Definer Bypass → Multi-Tenant Billing & Storage Exfiltration |
| `PAY-KC05` | CRITICAL | (`FBX-001/003/010/011`) AND (`FBX-006/FBX-009`) | Firebase Wildcard/Unscoped `list` & Missing App Check → Mass Tenant Dump & Stored XSS |
| `PAY-KC06` | HIGH | (`STR-011/014/015`) AND (`SUP-004/013/FBX-005/012`) | Payment-to-BaaS Identity & Subscription Desynchronization |

---

## GitHub Actions Fail-Closed CI/CD Snippet

```yaml
name: Payment & BaaS Zero-Dep SARIF Gate
on: [pull_request, push]

jobs:
  payment-baas-gate:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Run Unified Payment & BaaS Security Gate (LS-133 / LS-135 / LS-130)
        env:
          PYTHONDONTWRITEBYTECODE: "1"
        run: |
          python3 -B code_samples/unified_payment_baas_sarif_gate.py . \
            --fail-on HIGH \
            --sarif-out payment-baas.sarif
      - name: Upload SARIF 2.1.0 Results
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: payment-baas.sarif
```
