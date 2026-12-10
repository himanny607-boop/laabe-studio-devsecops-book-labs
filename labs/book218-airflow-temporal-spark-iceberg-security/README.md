# Airflow, Temporal, Spark & Iceberg Data Platform Security (`code_samples/`)

Zero-dependency Python 3.11+ production security auditing suite and OASIS SARIF 2.1.0 fail-closed CI/CD merge gate accompanying **Book218_EN**: *Airflow, Temporal, Spark & Iceberg Data Platform Security*.

- **Zero Third-Party Dependencies:** Runs strictly on the Python 3.11+ standard library (includes AST static analysis for Airflow DAGs, Temporal Python SDK workflows/workers, and PySpark/Trino SQL, plus built-in multi-document YAML/JSON/INI/Properties parsers).
- **Zero Bytecode Footprint:** Always executed with `PYTHONDONTWRITEBYTECODE=1 python3 -B` (`PYC_COUNT = 0`).
- **45 Single-Plane Rules + 6 Cross-Plane Kill-Chain Correlators = 51 OASIS SARIF 2.1.0 Rules.**
- **6 Enterprise Compliance Frameworks:** SOC 2, ISO 27001:2022, HIPAA, GDPR, PCI-DSS 4.0, and NIST SP 800-53 Rev. 5.
- **Ecosystem Alignment:** `LS-127` (Apache Airflow DAG & Temporal Workflow Orchestration Security Guard Pro), `LS-129` (Apache Spark, Iceberg & Trino Lakehouse ACL Hardening Guard Pro), `LS-115 ($799)` (900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite), plus free evaluators `tool_277` and `tool_279`.

---

## Module Inventory

| Module | Pillar / Scope | Rules / Correlators | Product Alignment |
| --- | --- | --- | --- |
| `airflow_dag_security_auditor.py` | Pillar I: Apache Airflow DAG AST & `airflow.cfg` / Helm Auditor (+ shared YAML/Properties parser) | `AFW-001`..`AFW-015` (15 rules) | `LS-127` / `tool_277` |
| `temporal_workflow_security_auditor.py` | Pillar II: Temporal Server mTLS/Authorizer/Web UI & Python SDK PayloadCodec/Determinism Auditor | `TMP-001`..`TMP-015` (15 rules) | `LS-127` / `tool_277` |
| `spark_iceberg_trino_acl_auditor.py` | Pillar III: Apache Spark Crypto/RPC/K8s, Apache Iceberg Catalog/Snapshot & Trino Row/Column ACL Auditor | `LKH-001`..`LKH-015` (15 rules) | `LS-129` / `tool_279` |
| `unified_data_platform_sarif_gate.py` | Pillar IV: Cross-Plane Kill-Chain Correlator + OASIS SARIF 2.1.0 Generator + Fail-Closed CI/CD Gate | `DPS-KC01`..`DPS-KC06` (6 chains) + 45 rules = **51 SARIF IDs** | `LS-127` / `LS-129` / `LS-115 ($799)` |
| `test_data_platform_security_suite.py` | Deterministic Zero-Bytecode Verification Suite | **251** independent `def test_*` unit tests | All 4 Pillars + SARIF + CLI |

---

## Rule Catalog Summary

### Pillar I: Apache Airflow (`AFW-001`..`AFW-015`)
- `AFW-001` (CRITICAL): `BashOperator` shell injection / unescaped Jinja `{{ dag_run.conf }}` / f-string interpolation
- `AFW-002` (CRITICAL): Unsafe dynamic execution (`eval`, `exec`, `compile`, `os.system`, `os.popen`, `subprocess(..., shell=True)`)
- `AFW-003` (CRITICAL): Hardcoded secrets, API keys, inline `Connection(password=...)`, or plaintext `sql_alchemy_conn` password
- `AFW-004` (CRITICAL): Missing, default, or weak `fernet_key` (< 32 chars)
- `AFW-005` (HIGH): `expose_config`, `expose_hostname`, or `expose_stacktrace` enabled in Webserver
- `AFW-006` (CRITICAL): Disabled RBAC / `airflow.api.auth.backend.default` / `AUTH_ROLE_PUBLIC = Admin`
- `AFW-007` (CRITICAL): Weak or default Flask `secret_key` (`temporary_key`, `< 32` chars)
- `AFW-008` (HIGH): Unsafe deserialization (`pickle`/`dill`/`marshal`/`yaml.load`) or `enable_xcom_pickling = True`
- `AFW-009` (HIGH): Sensitive PII or secrets pushed into unencrypted XCom metadata DB
- `AFW-010` (CRITICAL): Privileged `KubernetesPodOperator` (`privileged=True`, `run_as_user=0`, `host_network=True`, sensitive `hostPath`)
- `AFW-011` (HIGH): Plaintext metadata DB connection (`sslmode=disable`) or empty `[secrets] backend`
- `AFW-012` (MEDIUM): Missing DAG execution timeouts, `catchup=True`, or `max_active_runs > 16`
- `AFW-013` (HIGH): `SSHOperator`/`HttpOperator` TLS or host-key verification bypass (`verify=False`, `no_host_key_check=True`, `http://`)
- `AFW-014` (MEDIUM): Over-permissive DAG `access_control` (Public/Viewer edit) or `load_examples = True`
- `AFW-015` (MEDIUM): Unpinned `PythonVirtualenvOperator` packages or plaintext `http://` pip `index_urls`

### Pillar II: Temporal Durable Execution (`TMP-001`..`TMP-015`)
- `TMP-001` (CRITICAL): Plaintext Temporal `frontend` gRPC or disabled client mTLS (`requireClientAuth: false`)
- `TMP-002` (CRITICAL): Plaintext Temporal `internode` cluster RPC transport
- `TMP-003` (CRITICAL): Disabled Temporal `authorizer` or `claimMapper` (`noop`)
- `TMP-004` (CRITICAL): Missing client-side encrypted `DataConverter` / `PayloadCodec` in `Client.connect()`
- `TMP-005` (HIGH): Non-deterministic calls (`random`, `time`, `datetime.now`, `uuid4`, `requests`, `subprocess`) inside `@workflow.defn`
- `TMP-006` (HIGH): Wildcard namespace RBAC permissions (`*`, `system:admin` on broad roles)
- `TMP-007` (CRITICAL): Unauthenticated Temporal Web UI (`auth.enabled: false`) or wildcard CORS (`*`)
- `TMP-008` (HIGH): Plaintext SQL/Cassandra/Elasticsearch persistence or visibility datastore connection
- `TMP-009` (MEDIUM): Excessive workflow event history retention (> 90 days / 2160h)
- `TMP-010` (HIGH): Hardcoded passwords, JWT keys, or API keys in Temporal YAML or Python workers
- `TMP-011` (HIGH): Shared generic `default` task queue or excessive worker concurrency (> 5000)
- `TMP-012` (MEDIUM): Unsafe `RetryPolicy` (`maximum_attempts=0` without `non_retryable_error_types` or `backoff_coefficient <= 1.0`)
- `TMP-013` (HIGH): TLS verification bypass (`insecureSkipVerify`, `tls=False`) or legacy TLS 1.0/1.1
- `TMP-014` (HIGH): Over-permissive Temporal Nexus endpoint (`allowedCallerNamespaces: ["*"]`)
- `TMP-015` (MEDIUM): PII exposed in unencrypted Search Attributes or production `log.level: debug`

### Pillar III: Spark, Iceberg & Trino Lakehouse (`LKH-001`..`LKH-015`)
- `LKH-001` (CRITICAL): Disabled Spark RPC authentication (`spark.authenticate=false` or unset)
- `LKH-002` (CRITICAL): Disabled Spark network crypto, local shuffle encryption, or SSL
- `LKH-003` (HIGH): Disabled Spark UI/History ACLs (`spark.acls.enable=false`) or wildcard `*` ACLs
- `LKH-004` (CRITICAL): Hardcoded static S3/Azure/GCS credentials in Spark, Iceberg, or Trino configs
- `LKH-005` (HIGH): Privileged Spark-on-Kubernetes pods (`runAsUser: 0`, `privileged: true`, `hostPath`) or `maxExecutors > 500`
- `LKH-006` (CRITICAL): Plaintext `http://` or unauthenticated Iceberg REST Catalog / HMS SASL disabled
- `LKH-007` (CRITICAL): Iceberg metadata/snapshot path-traversal (`..`, `file://`) or untrusted warehouse bucket
- `LKH-008` (HIGH): Disabled Iceberg short-lived credential vending or wildcard `s3:*` IAM policy
- `LKH-009` (MEDIUM): Iceberg snapshot retention > 30 days or `write.metadata.delete-after-commit.enabled=false`
- `LKH-010` (CRITICAL): Trino `allow-all` access control, wildcard `allow: all`, or missing default-deny rule
- `LKH-011` (HIGH): Missing Trino row-level `filter` and dynamic column `mask` on PII/regulated tables
- `LKH-012` (CRITICAL): Trino plaintext HTTP, disabled internal HTTPS, or weak `internal-communication.shared-secret`
- `LKH-013` (HIGH): Trino authentication disabled (`NONE`) or wildcard user `impersonation`
- `LKH-014` (HIGH): Dynamic SQL injection in PySpark `spark.sql(f"...")` / Trino client or missing coordinator query audit logging
- `LKH-015` (MEDIUM): Disabled S3/GCS TLS, `trino.ssl.verification=NONE`, or missing `SSE-KMS` encryption

---

## Cross-Plane Kill-Chain Correlators (`DPS-KC01`..`DPS-KC06`)

| Chain ID | Severity | Title | Boolean Trigger Condition |
| --- | --- | --- | --- |
| `DPS-KC01` | CRITICAL | Airflow DAG RCE to Unauthenticated Spark Cluster Takeover & Cloud Credential Theft | `(AFW-001 \| AFW-002 \| AFW-010)` AND `(LKH-001 \| LKH-002 \| LKH-005)` AND `(LKH-004 \| AFW-003)` |
| `DPS-KC02` | CRITICAL | Airflow Control-Plane Hijack to Iceberg Catalog Tampering & Snapshot Path-Traversal Poisoning | `(AFW-004 \| AFW-005 \| AFW-006 \| AFW-007)` AND `(LKH-006 \| LKH-007 \| LKH-008)` |
| `DPS-KC03` | CRITICAL | Temporal Cleartext/Unauthenticated Plane to Event-History PII Harvest & Trino Wildcard Exfiltration | `(TMP-001 \| TMP-002 \| TMP-003 \| TMP-007)` AND `(TMP-004 \| TMP-008 \| TMP-010)` AND `(LKH-010 \| LKH-011 \| LKH-013)` |
| `DPS-KC04` | CRITICAL | Orchestration Secret & XCom Leakage Cascading Into Plaintext Lakehouse Interception | `(AFW-003 \| AFW-009 \| TMP-004 \| TMP-010)` AND `(LKH-002 \| LKH-012 \| LKH-015)` |
| `DPS-KC05` | HIGH | Unauthenticated Orchestration & Nexus Lateral Pivot to SQL Impersonation & Unmasked PII Dump | `(AFW-006 \| AFW-014 \| TMP-006 \| TMP-014)` AND `(LKH-010 \| LKH-011 \| LKH-013 \| LKH-014)` |
| `DPS-KC06` | HIGH | Orchestration Retry-Storm / Backfill Exhaustion Cascading Into Compute DoS & GDPR Retention Breach | `(AFW-012 \| TMP-011 \| TMP-012)` AND `(LKH-005 \| LKH-009 \| TMP-009)` |

---

## Quick Start (Zero-Bytecode Execution)

```bash
# Pillar I: Apache Airflow (LS-127 / tool_277)
PYTHONDONTWRITEBYTECODE=1 python3 -B airflow_dag_security_auditor.py \
  --target ./dags --json airflow_report.json --fail-on HIGH

# Pillar II: Temporal Durable Execution (LS-127 / tool_277)
PYTHONDONTWRITEBYTECODE=1 python3 -B temporal_workflow_security_auditor.py \
  --target ./temporal --json temporal_report.json --fail-on HIGH

# Pillar III: Spark, Iceberg & Trino Lakehouse (LS-129 / tool_279)
PYTHONDONTWRITEBYTECODE=1 python3 -B spark_iceberg_trino_acl_auditor.py \
  --target ./lakehouse --json lakehouse_report.json --fail-on HIGH

# Pillar IV: Unified Cross-Plane SARIF 2.1.0 Fail-Closed Gate (LS-115 ($799))
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_data_platform_sarif_gate.py \
  --target ./data-platform-repo \
  --sarif data_platform_gate.sarif \
  --json data_platform_gate.json \
  --fail-on HIGH
```

### Run Full Deterministic Unit Test Suite

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_data_platform_security_suite.py
find . -name '*.pyc' -o -name '__pycache__' | wc -l
```
