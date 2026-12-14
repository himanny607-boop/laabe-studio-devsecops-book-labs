# Book 383 Companion Lab (Lab #144)

**Book:** *API Gateway, GraphQL & Rate-Limit DDoS Cost Protection Engineering (2027 Edition)*
**Catalog:** Laabe Studio · QuanTong Master Inc. · 100% Zero Third-Party Dependencies (Python 3.11+ Stdlib Only) · MIT License

## Files
- `api_gateway_ddos_policy_auditor.py` — 18 deterministic API Gateway, GraphQL & DoW Cost Protection rules (`APIGW001`–`APIGW018`) with OASIS SARIF 2.1.0 output
- `graphql_complexity_and_dow_engine.py` — `GraphQlQueryCostAnalyzer`, `TokenBucketRateLimitSimulator` & `DdosWalletCostProtectionEngine`
- `api_gateway_attestation_ledger_and_gate.py` — `ApiGatewayAttestationLedger` (HMAC-SHA256 chained), `ApiGatewayDriftMonitor` (7 runtime signals) & `ApiGatewayReleaseGate`
- `test_api_gateway_ddos_suite.py` — **625 offline Python 3.11+ unit tests**

## Run Offline Verification (625 Unit Tests)
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
