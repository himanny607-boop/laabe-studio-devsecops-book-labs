# Book 352 Companion Lab (Lab #129) — Serverless & Cloud Egress FinOps: Stopping AWS, Cloudflare & Vercel Bill Shock (2027 Edition)

Zero-dependency Python 3.11+ MIT-licensed Serverless & Cloud Egress FinOps engineering lab accompanying **Book 352** (*Serverless & Cloud Egress FinOps: Stopping AWS, Cloudflare & Vercel Bill Shock (2027 Edition)*).

## Modules Included

1. **`serverless_egress_finops_auditor.py`** — 18 deterministic FinOps-as-Code rules (`SCEF001`–`SCEF018`) governing AWS Lambda reserved concurrency & recursive loop detection, Graviton arm64 adoption, VPC S3/DynamoDB Gateway Endpoints & NAT Gateway egress elimination (`<=10%`), cross-AZ routing (`<=15%`), public S3 egress blocking & CDN cache hit (`>=85%`), API Gateway payload compression, CloudWatch log retention (`<=90d`), async retry/DLQ guards, Cloudflare Workers CPU/subrequest/recursion guards, Cloudflare R2 zero-egress offload, KV/D1/DO write amplification control, WAF EDoS defense, Vercel Spend Management hard caps & webhook circuit breakers, Fast Data Transfer ISR caching, Image Optimization bounds, Fluid Compute duration, cost tagging (`>=95%`), and CI/CD pre-merge cost gates, with native **OASIS SARIF 2.1.0** export.
2. **`egress_topology_and_cost_modeler.py`** — Pure stdlib `CloudEgressCostModeler` (AWS Internet Egress, NAT Gateway, Cross-AZ, CloudFront, Vercel Fast Data Transfer overages vs. Cloudflare R2 `$0` egress), `ServerlessBillShockSimulator` (24-hour recursive Lambda loops & L7 EDoS bandwidth attacks), and `ArchitectureMigrationAdvisor`.
3. **`budget_circuit_breaker_ledger_and_gate.py`** — Pure stdlib `FinOpsCircuitBreakerLedger` (append-only HMAC-SHA256 hash chain rejecting raw cloud/API tokens), `BillShockCircuitBreaker` (7-signal real-time circuit breaker matrix: `NOMINAL` / `THROTTLE_EDGE` / `SHED_NON_CRITICAL` / `HARD_CIRCUIT_OPEN`), and `FinOpsDeployGate`.
4. **`test_serverless_egress_finops_lab_suite.py`** — **516 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
