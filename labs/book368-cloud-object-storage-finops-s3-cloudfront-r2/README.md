# Book 368 Companion Lab (Lab #137) — Cloud Object Storage FinOps: S3, CloudFront & R2 Cost Architecture

Zero-dependency Python 3.11+ companion engineering lab for **Book 368**:
*Cloud Object Storage FinOps: S3, CloudFront & R2 Cost Architecture (2027 Edition)*.

## Modules
- `storage_finops_policy_auditor.py` — 18 deterministic Cloud Object Storage FinOps rules (`STOR001`–`STOR018`) with OASIS SARIF 2.1.0 export.
- `egress_tiering_and_compaction_engine.py` — Multi-cloud S3 vs CloudFront vs Cloudflare R2 egress arbitrage calculator, Intelligent-Tiering vs Glacier Instant Retrieval optimizer, and Small-File Compaction & Multipart Orphan Sweep ROI engine.
- `storage_attestation_ledger_and_gate.py` — Append-only HMAC-SHA256 attestation ledger, raw AWS/R2/CloudFront credential leak blocker, 7-signal runtime storage/egress drift breaker, and CI/CD release gate.
- `test_storage_finops_s3_cloudfront_r2_suite.py` — 624 offline unit tests (MIT License, pure stdlib).

## Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
