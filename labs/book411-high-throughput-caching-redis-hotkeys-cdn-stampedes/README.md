# Book 411 Companion Lab (#158): High-Throughput Caching Engineering (Redis Hot-Keys & CDN Stampedes)

Zero-dependency Python 3.11+ engineering lab accompanying *High-Throughput Caching Engineering: Defeating Redis Hot-Keys & CDN Stampedes (2027 Edition)* (`Book411`).

## Modules
- `caching_policy_auditor.py` — 18-rule static caching resilience auditor (`CACH001`–`CACH018`) + OASIS SARIF 2.1.0 exporter.
- `caching_stampede_hotkey_engine.py` — `CacheStampedeCoalescingSimulator`, `RedisHotKeySkewAnalyzer`, and `CdnOriginShieldSavingsCalculator`.
- `caching_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 cache topology ledger, secret-leak guard, 7-signal drift breaker, and fail-closed release gate.
- `test_caching_engineering_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
