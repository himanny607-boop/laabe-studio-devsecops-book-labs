# Laabe Studio — DevSecOps & Cloud Security Technical Book Code Labs

Official **MIT-licensed companion code repository** for **12 flagship Amazon KDP technical engineering books** by **Laabe Studio** (QuanTong Master Inc).

Every lab contains **100% zero-dependency Python 3.11+ security auditors, unified SARIF 2.1.0 CI/CD gates, and full offline `unittest` suites** (**2,674 passing tests** across 12 books, **0 third-party dependencies**, **0 network calls**).

> **Note on Scope:** In the tradition of O'Reilly and Manning companion repositories, this public repo includes **only the open-source companion Python code labs, runnable demos, and unit tests**. Full architectural blueprints, threat models, production remediation playbooks, and enterprise case studies are available in the published **Amazon KDP editions** and the **Laabe Studio Pro CLI Suite**.

---

## Laabe Studio Ecosystem & Full Editions

- **Amazon KDP Full Technical Editions & Enterprise Pro 129+ CLI Suite**: https://laabe-studio.pages.dev/
- **52 Free MIT DevSecOps Mini CLI Scanners**: https://github.com/himanny607-boop/laabe-studio-devsecops-mini
- **284+ Free Offline Browser DevTools (GitHub Pages)**: https://himanny607-boop.github.io/laabe-studio-site/
- **Cyber-Noir Interactive Arcade**: https://himanny607-boop.github.io/laabe-studio-cyber-noir-arcade/

---

## Companion Code Labs Index (12 Technical Books · 2,674 Verified Tests)

| Book | Technical Book Title | Lab Directory | Unit Tests | Core Engineering & Security Topics |
|---|---|---|---|---|
| **Book 218** | **Airflow, Temporal, Spark & Iceberg Data Platform Security** | [`labs/book218-airflow-temporal-spark-iceberg-security`](./labs/book218-airflow-temporal-spark-iceberg-security) | 251 PASS | Apache Airflow DAG hardening, Temporal workflow isolation, Spark/Iceberg/Trino ACL governance & SARIF CI gate |
| **Book 217** | **Post-Quantum Cryptography, CBOM & TLS 1.3 Migration Engineering** | [`labs/book217-post-quantum-cbom-tls13-migration`](./labs/book217-post-quantum-cbom-tls13-migration) | 224 PASS | NIST FIPS 203/204/205 PQC CBOM inventory, Harvest-Now-Decrypt-Later (HNDL) risk scoring & TLS 1.3 hybrid KEM auditing |
| **Book 214** | **Cilium eBPF, Istio Service Mesh & Gateway API Security** | [`labs/book214-cilium-ebpf-istio-gatewayapi-security`](./labs/book214-cilium-ebpf-istio-gatewayapi-security) | 244 PASS | Cilium eBPF/Falco runtime policy auditing, Istio strict mTLS & AuthZ verification, Kubernetes Gateway API edge hardening |
| **Book 210** | **ClickHouse, OpenSearch & High-Volume SIEM Security** | [`labs/book210-clickhouse-opensearch-siem-security`](./labs/book210-clickhouse-opensearch-siem-security) | 243 PASS | ClickHouse & Vector log pipeline hardening, OpenSearch RBAC/DLS/FLS enforcement & SIEM ingestion integrity |
| **Book 209** | **HashiCorp Vault, PKI & Zero-Trust Secrets Engineering** | [`labs/book209-hashicorp-vault-pki-zerotrust-secrets`](./labs/book209-hashicorp-vault-pki-zerotrust-secrets) | 225 PASS | Vault HCL ACL policy auditing, internal PKI certificate chain hygiene & Kubernetes Vault Agent Injector hardening |
| **Book 206** | **Multi-Cloud FinOps, GCP VPC-SC & Azure Entra Security** | [`labs/book206-multicloud-finops-gcp-vpcsc-azure-entra`](./labs/book206-multicloud-finops-gcp-vpcsc-azure-entra) | 202 PASS | AWS/GCP/Azure cloud FinOps waste detection, GCP BigQuery/VPC Service Controls & Azure Entra ID / AKS hardening |
| **Book 202** | **Databricks Unity Catalog, GitLab CI & ArgoCD Security** | [`labs/book202-databricks-unity-catalog-gitlab-argocd`](./labs/book202-databricks-unity-catalog-gitlab-argocd) | 206 PASS | Databricks Unity Catalog governance, GitLab CI runner supply-chain hardening & ArgoCD GitOps manifest auditing |
| **Book 200** | **Enterprise DevSecOps & Cloud Governance Master Bible (200th Edition)** | [`labs/book200-enterprise-devsecops-governance-bible`](./labs/book200-enterprise-devsecops-governance-bible) | 240 PASS | 6-domain unified enterprise SARIF gate: Cloud IAM/SCP, K8s GitOps, Lakehouse/DB, Edge WAF, AI Agent boundaries & Compliance |
| **Book 198** | **Cloudflare Zero Trust, Snowflake RBAC & Kafka Security** | [`labs/book198-cloudflare-zerotrust-snowflake-kafka-security`](./labs/book198-cloudflare-zerotrust-snowflake-kafka-security) | 205 PASS | Cloudflare WAF/Access/Workers hardening, Snowflake RBAC & dynamic data masking, Kafka & Redis/Valkey security |
| **Book 194** | **OpenTelemetry Observability, PII Redaction & SIEM Engineering** | [`labs/book194-opentelemetry-pii-redaction-siem`](./labs/book194-opentelemetry-pii-redaction-siem) | 215 PASS | OTel span/log PII & secret redaction auditing, collector pipeline hardening & SIEM correlation integrity |
| **Book 193** | **PostgreSQL Multi-Tenant RLS & AWS Organizations SCP Security** | [`labs/book193-postgresql-multitenant-rls-aws-scp`](./labs/book193-postgresql-multitenant-rls-aws-scp) | 180 PASS | PostgreSQL multi-tenant Row Level Security (RLS), PII column auditing & AWS Organizations Service Control Policy (SCP) guardrails |
| **Book 190** | **Kafka, Redis/Valkey & ISO 27001:2022 Security Handbook (190th Edition)** | [`labs/book190-kafka-redis-valkey-iso27001-security`](./labs/book190-kafka-redis-valkey-iso27001-security) | 239 PASS | Apache Kafka broker/ACL hardening, Redis/Valkey TLS & AUTH auditing, and ISO/IEC 27001:2022 Annex A compliance checks |

---

## Quick Start (One-Line Lab Execution)

Clone the repository and run any book's complete companion lab offline with **zero `pip install`** and **zero `.pyc` artifacts**:

```bash
git clone https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs.git
cd laabe-studio-devsecops-book-labs

# Run Book 218 (Airflow, Temporal, Spark & Iceberg Security) lab suite:
(cd labs/book218-airflow-temporal-spark-iceberg-security && PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v)

# Run Book 217 (Post-Quantum Cryptography, CBOM & TLS 1.3 Migration) lab suite:
(cd labs/book217-post-quantum-cbom-tls13-migration && PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v)

# Run Book 200 (200th Edition Enterprise DevSecOps & Cloud Governance Bible) lab suite:
(cd labs/book200-enterprise-devsecops-governance-bible && PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v)
```

### Run All 12 Book Lab Suites (2,674 Tests) in One Command

```bash
for lab in labs/*; do
  echo "=== Running $lab ==="
  (cd "$lab" && PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py")
done
```

---

## Get the Complete Books & Enterprise Pro CLI Toolkits

- **Full Amazon KDP Technical Monographs** (complete architecture chapters, attack/defense walkthroughs, production runbooks & compliance mappings): Browse all editions at **https://laabe-studio.pages.dev/**
- **129+ Enterprise Pro Zero-Dep CLI Scanners** (expanded production rule packs, SARIF 2.1.0 GitHub Code Scanning, CI policy gates & automated remediation): **https://laabe-studio.pages.dev/**
- **52 Free MIT Mini CLI Scanners**: **https://github.com/himanny607-boop/laabe-studio-devsecops-mini**

## License

All companion code samples and test suites in this repository are licensed under the [MIT License](./LICENSE).
Copyright © QuanTong Master Inc (Laabe Studio).
