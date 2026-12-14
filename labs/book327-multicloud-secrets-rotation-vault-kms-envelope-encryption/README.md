# Book 327 Companion Lab (Lab #116) -- 2027 Multi-Cloud Secrets Rotation, Vault & KMS Envelope Encryption

Zero-dependency Python 3.11+ MIT-licensed security engineering lab accompanying **Book 327** (*2027 Multi-Cloud Secrets Rotation, Vault & KMS Envelope Encryption*) and commercial milestone kit **`LS-210 ($29)` (210th Edition)**.

## Modules Included

1. **`multicloud_secrets_kms_auditor.py`** -- 18 deterministic audit rules (`MSR001`-`MSR018`) covering static cloud credentials vs. OIDC federation, KMS KEK annual rotation ceilings, DEK envelope AAD binding and usage bounds, AEAD cipher/nonce hygiene, Vault root token elimination, KMS/HSM Auto-Unseal & Shamir quorum thresholds, dynamic secret lease TTL caps, zero-downtime dual-slot rotation, high-entropy hardcoded secret scanning, KMS key-policy least privilege, cross-environment KEK isolation, redundant HMAC-masked Vault audit sinks, Kubernetes etcd KMS v2 & CSI tmpfs mounts, dual-approver break-glass elevation, deletion windows & version retention, TLS 1.3 + mTLS enforcement, multi-region KEK replication drift, and tamper-evident audit ledgers with native **OASIS SARIF 2.1.0** export.
2. **`kms_envelope_and_vault_lease_engine.py`** -- Pure stdlib RFC 5869 HKDF-SHA256 + Authenticated Encrypt-then-MAC `EnvelopeEncryptionEngine` (KEK versioning, mandatory tenant/resource AAD binding, nonce-reuse guard, zero-re-encrypt KEK `rewrap_envelope`) and `VaultDynamicLeaseBroker` (hard TTL clamps, renewal ceilings, prefix revocation, expired lease reaping).
3. **`secrets_rotation_coordinator_and_ledger.py`** -- Zero-downtime 4-stage `DualSlotRotationCoordinator` (`CREATE -> SET -> TEST -> FINISH` with grace-window dual acceptance, failure abort, and `AWSPREVIOUS` rollback), `compare_multicloud_kms_posture`, and tamper-evident HMAC-SHA256 `SecretsAuditLedger`.
4. **`test_multicloud_secrets_kms_lab_suite.py`** -- **417 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Commercial Upgrade

Upgrade to **`LS-210 ($29)`** (*210th Edition Multi-Cloud Secrets Rotation, Vault & KMS Envelope Kit*) at https://laabe-studio.pages.dev/ for 26-rule (`MCSR001`-`MCSR026`) production Python + TypeScript CLI packs, interactive HTML workbench, CI/CD SARIF workflows, and multi-seat commercial licensing.
