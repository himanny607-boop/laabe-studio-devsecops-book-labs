# Cloudflare Zero Trust, Snowflake RBAC & Kafka/Redis Security Audit Suite

Zero-dependency Python 3.11+ deterministic security auditing suite accompanying **Book198_EN: Cloudflare Zero Trust, Snowflake RBAC & Kafka/Redis Security**.

## Components

| Module | Product SKU / Tool ID | Rule Range | Scope |
| --- | --- | --- | --- |
| `cloudflare_zerotrust_auditor.py` | `LS-112` (`CloudflareZeroTrustEdgeGuard Pro`) / `tool_237` | `CFZT-001`..`CFZT-015` | Cloudflare TLS Full (Strict), HSTS/min-TLS-1.2+, WAF Managed/OWASP rulesets, Rate Limiting, Access IdP/JWT/mTLS, `cloudflared` origin-cloaking & WARP CIDR segmentation, DNSSEC/CAA, Workers secret hygiene, R2 exposure, API Shield, Bot Management, Logpush (JSON snapshot or Terraform `.tf`) |
| `snowflake_rbac_masking_auditor.py` | `LS-113` (`SnowflakeRBACAndMaskingGuard Pro`) / `tool_238` | `SNWK-001`..`SNWK-015` | Snowflake RBAC directed role-graph DAG transitive closure & `ACCOUNTADMIN`/`SECURITYADMIN` escalation/cycle detection, `MANAGE GRANTS`/SoD, `PUBLIC`/orphan roles, Network Policy & PrivateLink, MFA & RSA Key-Pair/OAuth2, Dynamic Data Masking (DDM), Row Access Policy (RAP), Object Tagging PII lineage, Secure Data Sharing/Reader Accounts, Storage Integrations, Time-Travel/Tri-Secret Secure, `ACCESS_HISTORY` & Resource Monitors (JSON snapshot or SQL DDL) |
| `kafka_redis_security_auditor.py` | `LS-114` (`KafkaKRaftAndRedisACLGuard Pro`) / `tool_239` | `MSGK-001`..`MSGK-015` | Redis/Valkey `redis.conf` + `users.acl` least-privilege ACLs, blocking RCE/destructive commands (`FLUSHALL`, `CONFIG`, `EVAL`, `DEBUG`, `MODULE`), `protected-mode`/`bind`/TLS 1.3 mTLS, persistence & ACL logs; Apache Kafka KRaft mode (zero ZooKeeper), `SASL_SSL` (`SCRAM-SHA-512`/`OAUTHBEARER`), fail-closed `StandardAuthorizer`, `super.users` minimization, Controller Quorum TLS/mTLS, Schema Registry mTLS, retention & audit logging |
| `unified_edge_dw_msg_sarif_gate.py` | `LS-100` (`$699` 200-Seat Enterprise Crown Suite) | `EZDM-001`..`EZDM-006` | Cross-layer kill-chain correlation across Edge, Data Warehouse, and Messaging planes; 5-framework compliance scorecard (SOC 2, ISO 27001:2022, PCI-DSS 4.0, NIST SP 800-207, GDPR Art. 32); deterministic risk score (`0-100`) & grade (`A-F`); OASIS SARIF 2.1.0 generator; CI/CD CLI merge gate |
| `test_edge_dw_msg_security_suite.py` | Verification Suite | `190+` unit tests | Comprehensive positive, negative, edge-case, parser (Terraform HCL, Snowflake SQL DDL, Redis `redis.conf`/`users.acl`, Kafka `server.properties`), RBAC DAG escalation/cycle, cross-layer correlation, SARIF 2.1.0, and CLI exit-code tests |

## Quick Start (Zero Bytecode Execution)

Run the full unit test suite without creating `__pycache__` or `.pyc` files:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_edge_dw_msg_security_suite.py
```

Run individual plane auditors:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B cloudflare_zerotrust_auditor.py \
  --input cloudflare_snapshot.json \
  --json-out cf_findings.json

PYTHONDONTWRITEBYTECODE=1 python3 -B snowflake_rbac_masking_auditor.py \
  --input snowflake_schema.sql \
  --json-out snwk_findings.json

PYTHONDONTWRITEBYTECODE=1 python3 -B kafka_redis_security_auditor.py \
  --input server.properties \
  --json-out kafka_findings.json
```

Run the unified CI/CD SARIF 2.1.0 security gate:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_edge_dw_msg_sarif_gate.py \
  --cf-config cloudflare_snapshot.json \
  --snowflake-config snowflake_snapshot.json \
  --msg-config kafka_redis_snapshot.json \
  --sarif security_gate.sarif \
  --json-out security_gate.json \
  --fail-on HIGH
```

### Exit Codes

- `0`: Audit passed (no findings at or above `--fail-on` threshold).
- `2`: Gate blocked (one or more findings at or above `--fail-on` threshold).
