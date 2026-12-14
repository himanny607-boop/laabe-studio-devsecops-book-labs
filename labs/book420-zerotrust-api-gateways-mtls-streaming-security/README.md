# Book 420 Companion Lab (#163): Zero-Trust API Gateways, mTLS & Streaming Data Security Architecture

Zero-dependency Python 3.11+ engineering lab accompanying *2027 Zero-Trust API Gateways, mTLS & Streaming Data Security Architecture Handbook* (`Book420`).

## Modules
- `zt_gateway_policy_auditor.py` — 18-rule Zero-Trust API Gateway, mTLS & Streaming Security static auditor (`ZTGW001`–`ZTGW018`) + OASIS SARIF 2.1.0 exporter.
- `zt_mtls_streaming_engine.py` — `MtlsCertificateChainValidator`, `AdaptiveGatewayQuotaLimiter`, and `StreamingEventIntegrityVerifier`.
- `zt_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 gateway & rotation ledger, secret-leak guard, 7-signal Zero-Trust drift breaker, and fail-closed release gate.
- `test_zt_gateway_streaming_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
