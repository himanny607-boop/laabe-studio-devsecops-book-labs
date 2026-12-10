# PostgreSQL Multi-Tenant RLS & AWS Organizations SCP Security Audit Suite

Zero-dependency Python 3.11+ deterministic security auditing suite accompanying **Book193_EN: PostgreSQL Multi-Tenant RLS & AWS Organizations SCP Security**.

## Components

| Module | Product SKU / Tool ID | Rule Range | Scope |
| --- | --- | --- | --- |
| `postgres_rls_pii_auditor.py` | `LS-109` (`PostgresRLSAndPIIVaultGuard Pro`) / `tool_229` | `PGRLS-001`..`PGRLS-020` | PostgreSQL 15+ RLS, PgBouncer transaction pooling, PII KMS/Vault envelope encryption, TLS/SCRAM, pgAudit, logical replication, FK/index oracles (JSON snapshot or raw SQL DDL) |
| `aws_org_scp_auditor.py` | `LS-110` (`AWS IAM SCP & OrgGuardrail Pro`) / `tool_230` | `AWSSCP-001`..`AWSSCP-020` | AWS Organizations tree, SCP 5,120-byte minified quota, 5-SCP attachment quota, OU inheritance, RCP data perimeters, Break-Glass MFA, RDS/KMS/S3/VPC/IAM guardrails |
| `unified_rls_scp_sarif_gate.py` | `LS-100` (`$699` Enterprise Suite) | `DBORG-001`..`DBORG-005` | Cross-layer kill-chain correlation, deterministic risk score (0–100), OASIS SARIF 2.1.0 generator, CI/CD exit gate |
| `test_rls_scp_security_suite.py` | Verification Suite | `175+` unit tests | End-to-end positive, negative, edge-case, DDL parser, OU inheritance, SARIF 2.1.0, and CLI exit-code tests |

## Quick Start (Zero Bytecode Execution)

Run the full unit test suite without writing `__pycache__` or `.pyc` files:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_rls_scp_security_suite.py
```

Run the standalone PostgreSQL auditor against a SQL DDL file or JSON catalog snapshot:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B postgres_rls_pii_auditor.py \
  --input schema.sql \
  --json-out pg_findings.json
```

Run the standalone AWS Organizations SCP/RCP auditor:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B aws_org_scp_auditor.py \
  --input aws_org_snapshot.json \
  --json-out aws_findings.json
```

Run the unified CI/CD SARIF 2.1.0 gate:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_rls_scp_sarif_gate.py \
  --pg-config schema.sql \
  --aws-config aws_org_snapshot.json \
  --sarif security_gate.sarif \
  --json-out security_gate.json \
  --fail-on HIGH
```

### Exit Codes

- `0`: Audit passed (no findings at or above `--fail-on` threshold).
- `2`: Gate blocked (one or more findings at or above `--fail-on` threshold).
