# Laabe Studio — DevSecOps & Cloud Security Technical Book Code Labs

Official **MIT-licensed companion code repository** for **13 flagship Amazon KDP technical engineering books** by **Laabe Studio** (QuanTong Master Inc), headlined by the **1000-SKU 24-Chapter Dark-Gold Master Codex (`Book 222`)**.

Every lab contains **100% zero-dependency Python 3.11+ security auditors, unified SARIF 2.1.0 CI/CD gates, and full offline `unittest` suites** (**2,946 passing tests** across 13 books, **0 third-party dependencies**, **0 network calls**).

> **Note on Scope:** In the tradition of O'Reilly and Manning companion repositories, this public repo includes **only the open-source companion Python code labs, runnable demos, and unit tests**. Full architectural blueprints, threat models, production remediation playbooks, and enterprise case studies are available in the published **Amazon KDP editions** and the **Laabe Studio Enterprise Sovereign Vault (`LS-130 $999`)**.

---

## Featured Milestone: Book 222 (1000-SKU Master Codex) & `LS-130 ($999)` Sovereign Vault

- **Book 222 (`$14.99` KDP Edition)** — *The 1000-SKU Sovereign Enterprise DevSecOps, Edge & SLSA Master Codex* ([`labs/book222-sovereign-enterprise-devsecops-master-codex`](./labs/book222-sovereign-enterprise-devsecops-master-codex)): **48 deterministic rules**, **10 cross-domain kill-chain correlators**, **Seven-Framework Compliance Matrix** (`EU DORA`, `NIS2`, `SOC 2 Type II`, `ISO 27001:2022`, `HIPAA`, `PCI-DSS 4.0`, `EU AI Act`), native **SARIF 2.1.0**, and **272 passing unit tests**.
- **Enterprise Commercial Upgrade — `LS-130 ($999)`** (*1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault*): Multi-org policy packs, automated Terraform / Wrangler / GitHub Actions remediation modules, board compliance packs, and 500-seat commercial licensing → **https://laabe-studio.pages.dev/**

---

## Laabe Studio Ecosystem & Full Editions

- **Official Storefront (`LS-130 $999` Master Vault, 130+ Pro CLI Toolkits & Amazon KDP Full Editions)**: https://laabe-studio.pages.dev/
- **290+ Free Offline Browser DevTools & Security Evaluators (GitHub Pages)**: https://himanny607-boop.github.io/laabe-studio-site/
- **Laabe Studio Substack Deep-Dive Engineering Newsletter**: https://laabestudio.substack.com/
- **52 Free MIT DevSecOps Mini CLI Scanners**: https://github.com/himanny607-boop/laabe-studio-devsecops-mini
- **Cyber-Noir Interactive Arcade**: https://himanny607-boop.github.io/laabe-studio-cyber-noir-arcade/

---

## Companion Code Labs Index (13 Technical Books · 2,946 Verified Tests)

| Book | Technical Book Title | Lab Directory | Unit Tests | Core Engineering & Security Topics |
|---|---|---|---|---|
| **Book 222 (1000-SKU Codex)** | **The 1000-SKU Sovereign Enterprise DevSecOps, Edge & SLSA Master Codex** | [`labs/book222-sovereign-enterprise-devsecops-master-codex`](./labs/book222-sovereign-enterprise-devsecops-master-codex) | **272 PASS** | Cloudflare Workers/D1/R2 edge Zero-Trust, GitHub OIDC & SLSA Level 3 provenance, NIST FIPS 203/204/205 PQC CBOM, 7-Framework Compliance (`DORA`/`NIS2`/`SOC2`/`ISO27001`/`HIPAA`/`PCI-DSS 4.0`/`EU AI Act`) & 10 kill chains |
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

# Run Book 222 (1000-SKU Sovereign Enterprise DevSecOps, Edge & SLSA Master Codex — 272 tests):
(cd labs/book222-sovereign-enterprise-devsecops-master-codex && PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v)

# Run Book 222 Sovereign SARIF Hub CLI demo (48 rules, 10 kill chains, 7 frameworks):
(cd labs/book222-sovereign-enterprise-devsecops-master-codex && PYTHONDONTWRITEBYTECODE=1 python3 -B unified_sovereign_sarif_hub.py --demo-hardened --format summary)

# Run Book 218 (Airflow, Temporal, Spark & Iceberg Security) lab suite:
(cd labs/book218-airflow-temporal-spark-iceberg-security && PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v)

# Run Book 200 (200th Edition Enterprise DevSecOps & Cloud Governance Bible) lab suite:
(cd labs/book200-enterprise-devsecops-governance-bible && PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v)
```

### Run All 13 Book Lab Suites (2,946 Tests) in One Command

```bash
for lab in labs/*; do
  echo "=== Running $lab ==="
  (cd "$lab" && PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py")
done
```

---

## Get the Complete Books & Enterprise Pro CLI Toolkits

- **Enterprise Sovereign Flagship — `LS-130 ($999)`** (*1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault*): **https://laabe-studio.pages.dev/**
- **Full Amazon KDP Technical Monographs** (complete 24-chapter architectures, attack/defense walkthroughs, production runbooks & compliance mappings): **https://laabe-studio.pages.dev/**
- **290+ Free Offline Browser DevTools & Sovereign Security Evaluators**: **https://himanny607-boop.github.io/laabe-studio-site/**
- **Laabe Studio Substack Technical Newsletter**: **https://laabestudio.substack.com/**
- **52 Free MIT Mini CLI Scanners**: **https://github.com/himanny607-boop/laabe-studio-devsecops-mini**

## License

All companion code samples and test suites in this repository are licensed under the [MIT License](./LICENSE).
Copyright © QuanTong Master Inc (Laabe Studio).
