# Book 388 Companion Lab (Lab #147): Zero-Outage Secrets Rotation, KMS Lifecycle & TLS Certificate Automation

- **630 Offline Python 3.11+ Unit Tests** (`0` third-party dependencies, pure stdlib, MIT License)
- **18 Deterministic Secrets/KMS/TLS Rules (`SECKMS001`–`SECKMS018`)** with **OASIS SARIF 2.1.0** export
- **Dual-Active Grace Rotation Engine, KMS Envelope Key Lifecycle & ACME/mTLS Auto-Renewal Simulator**
- **HMAC-SHA256 Attestation Ledger, Private Key Leak Scanner, 7-Signal Drift Monitor & Release Gate**

## Quick Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
