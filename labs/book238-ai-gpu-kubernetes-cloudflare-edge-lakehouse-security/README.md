# AI GPU Kubernetes, Cloudflare Edge & Lakehouse Security — Zero-Dependency Python 3.11+ Suite

Companion source code for **Laabe Studio Zero-Dependency Cloud Security Engineering — Volume 38: *AI GPU Kubernetes, Cloudflare Edge & Lakehouse Security***.

- **100% Python 3.11+ Standard Library** — zero `pip` installs, zero external wheels, air-gap safe.
- **60 Deterministic Rules** — 18 AI GPU Kubernetes (`GPU-001`..`GPU-018`), 18 Cloudflare Edge & WAF (`CFE-001`..`CFE-018`), 18 Data Lakehouse (`LKH-001`..`LKH-018`), and 6 Cross-Plane Kill-Chain Correlators (`GCL-KC01`..`GCL-KC06`).
- **OASIS SARIF 2.1.0 Native** — direct GitHub Code Scanning / GitLab SAST integration with `relatedLocations` for correlated kill chains.
- **Push-Protection & Bytecode Safe** — zero static credential literals in code or tests (runtime string concatenation only), safe under `PYTHONDONTWRITEBYTECODE=1 python3 -B`.

---

## Module Architecture & Laabe Studio Ecosystem Mapping

| Module | Scope & Rule IDs | Built-In Quantitative Evaluator | Commercial CLI & Free Online Utilities |
| :--- | :--- | :--- | :--- |
| `gpu_k8s_isolation_auditor.py` | Pillar I: Multi-Tenant GPU Kubernetes, NVIDIA MIG/DRA, NCCL/RoCEv2, Confidential Computing TEE, vLLM/Triton/Ray, SafeTensors (`GPU-001`..`GPU-018`) | `calculate_gpu_dow_exposure(...)` (VRAM/MIG/HPA Denial-of-Wallet calculator) | **`LS-143 ($129)`** (*Autonomous Kubernetes GPU Cluster & NVIDIA MIG Security Guard Pro CLI*) · **`tool_317`**, **`tool_318`** |
| `cloudflare_edge_waf_auditor.py` | Pillar II: Cloudflare Workers `wrangler.toml`, WAF, R2/KV/D1, Origin Pulls mTLS, Access JWT, SSRF, Tunnel, AI Gateway, API Shield, Turnstile, Logpush (`CFE-001`..`CFE-018`) | `evaluate_edge_burst_shielding(...)` (Edge burst & origin spillover calculator) | **`LS-142 ($99)`** (*Cloudflare Workers, R2 & Edge WAF Security Guard Pro CLI*) · **`tool_319`**, **`tool_320`** |
| `lakehouse_catalog_pii_auditor.py` | Pillar III: Apache Iceberg, Delta Lake, Polaris, Unity Catalog, Snowflake, BigQuery, KMS, Column Masking/RLS, GDPR Vacuum, WAP, UDFs (`LKH-001`..`LKH-018`) | `evaluate_lakehouse_retention_masking(...)` (GDPR Art. 17 & PII coverage evaluator) | **`LS-144 ($89)`** (*Snowflake, BigQuery & Lakehouse Data Masking Guard Pro CLI*) · **`tool_321`** |
| `unified_triplane_sarif_gate.py` | Pillar IV: Cross-Plane Kill-Chain Correlator (`GCL-KC01`..`GCL-KC06`) + Unified OASIS SARIF 2.1.0 CI/CD Merge Gate | `correlate_kill_chains(...)` + `build_unified_sarif(...)` | **`LS-130 ($999)`** (*Laabe Studio Enterprise Master Security Vault*) · **`tool_322`** |
| `test_triplane_gpu_edge_lakehouse_suite.py` | 320+ independent `unittest` verification cases covering all 60 rules, evaluators, parsers, SARIF 2.1.0, and CLI exit codes | Full automated regression suite | Zero-dependency CI gate reference |

---

## Quickstart (Zero Bytecode)

```bash
# Run the full 320+ unit test suite with zero .pyc / __pycache__ generation
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_triplane_gpu_edge_lakehouse_suite.py

# Audit Pillar I: GPU Kubernetes manifests
PYTHONDONTWRITEBYTECODE=1 python3 -B gpu_k8s_isolation_auditor.py \
  --input ./k8s_gpu_manifests/ --format sarif --fail-on high --out gpu.sarif

# Audit Pillar II: Cloudflare Workers, wrangler.toml, Tunnel & WAF configs
PYTHONDONTWRITEBYTECODE=1 python3 -B cloudflare_edge_waf_auditor.py \
  --input ./cloudflare_edge/ --format sarif --fail-on high --out edge.sarif

# Audit Pillar III: Iceberg / Delta / Polaris / Snowflake / BigQuery configs
PYTHONDONTWRITEBYTECODE=1 python3 -B lakehouse_catalog_pii_auditor.py \
  --input ./lakehouse_catalog/ --format sarif --fail-on high --out lakehouse.sarif

# Run Unified 60-Rule Tri-Plane Correlator & OASIS SARIF 2.1.0 Merge Gate
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_triplane_sarif_gate.py \
  --gpu ./k8s_gpu_manifests/ \
  --edge ./cloudflare_edge/ \
  --lakehouse ./lakehouse_catalog/ \
  --format sarif --fail-on high --out triplane-gate.sarif
```

---

## Deterministic Exit Code Contract

- `0`: Pass — zero findings at or above `--fail-on` severity threshold.
- `1`: Fail-closed input/runtime error — missing path, malformed JSON/TOML, or invalid arguments.
- `2`: Policy violation — one or more pillar findings or cross-plane kill chains meet/exceed `--fail-on` (Note: standalone `gpu_k8s_isolation_auditor.py` returns `1` on `--fail-on` match, while `cloudflare_edge_waf_auditor.py`, `lakehouse_catalog_pii_auditor.py`, and `unified_triplane_sarif_gate.py` return `2` on policy violations and `1` on input/parse errors).

---

## Complete 60-Rule Reference

### Pillar I: AI GPU Kubernetes (`GPU-001`..`GPU-018`)
- `GPU-001` (CRITICAL): Privileged GPU container (`securityContext.privileged: true`)
- `GPU-002` (CRITICAL): Shared `hostIPC` or `hostPID` namespaces enabling CUDA IPC sniffing
- `GPU-003` (HIGH): Unisolated GPU time-slicing or CUDA MPS without NVIDIA MIG (`single|mixed`)
- `GPU-004` (CRITICAL): Direct `/dev/nvidia*` or `/usr/local/cuda` `hostPath` mounts
- `GPU-005` (HIGH): Cleartext NCCL / RDMA / RoCEv2 collective transport without TLS/IPsec or NetworkPolicy
- `GPU-006` (HIGH): Missing NVIDIA Confidential Computing (`CC-On`) + TEE attestation for regulated weights
- `GPU-007` (HIGH): Writable model-weight or LoRA PVC mount (`readOnly: false`) in inference pods
- `GPU-008` (CRITICAL): Unauthenticated Triton / vLLM / Ray Serve ports (`8000/8001/8002/8265`)
- `GPU-009` (HIGH): Missing GPU `ResourceQuota`/`LimitRange` or uncapped HPA `maxReplicas`
- `GPU-010` (HIGH): Over-privileged Kubernetes `ServiceAccount` (`pods/exec` / `secrets`) on GPU pods
- `GPU-011` (MEDIUM): Unpinned mutable CUDA/vLLM container image (`:latest` or missing `@sha256:`)
- `GPU-012` (HIGH): Missing `RuntimeDefault`/`Localhost` seccomp or dangerous Linux capabilities
- `GPU-013` (MEDIUM): Missing DRA `ResourceClaim` tenant isolation labels or shared `DeviceClass`
- `GPU-014` (MEDIUM): DCGM Exporter `/metrics` (port `9400`) exposed without TLS or scrape allowlist
- `GPU-015` (HIGH): Unencrypted NVMe local scratch/checkpoint storage for PII fine-tuning
- `GPU-016` (HIGH): Unconstrained outbound egress (`0.0.0.0/0`) from GPU training pods
- `GPU-017` (CRITICAL): Unsafe pickle/PyTorch `.pt`/`.bin` weight loading without `safetensors` & SHA-256
- `GPU-018` (MEDIUM): Missing GPU node taint/toleration separation on dedicated H100/B200 pools

### Pillar II: Cloudflare Workers, Edge WAF & Zero-Trust (`CFE-001`..`CFE-018`)
- `CFE-001` (CRITICAL): Plaintext secrets inside `wrangler.toml` `[vars]`
- `CFE-002` (HIGH): Cloudflare WAF rules running in `log`/`simulate` mode
- `CFE-003` (CRITICAL): Public R2 object bucket (`r2.dev` or unauthenticated custom domain)
- `CFE-004` (HIGH): Overly broad Workers KV / R2 / D1 bindings on read-only public routes
- `CFE-005` (HIGH): Disabled Authenticated Origin Pulls (mTLS) / Origin CA verification
- `CFE-006` (CRITICAL): Missing or unverified Cloudflare Access JWT (`aud`/`iss`/JWKS)
- `CFE-007` (CRITICAL): Unvalidated dynamic `fetch(userUrl)` enabling Edge SSRF
- `CFE-008` (HIGH): Missing Edge Rate Limiting or excessive burst (`>600 req/min`)
- `CFE-009` (HIGH): Weak SSL/TLS mode (`off`/`flexible`/`full`) or `min_tls_version < 1.3`
- `CFE-010` (MEDIUM): Missing HTTP security headers (`HSTS preload`, `CSP`, `X-Content-Type-Options`)
- `CFE-011` (CRITICAL): Cloudflare Tunnel (`cloudflared`) `noTLSVerify: true` or wildcard catch-all
- `CFE-012` (HIGH): Unprotected Workers AI / AI Gateway lacking prompt cap, PII redaction, or token budget
- `CFE-013` (HIGH): Missing API Shield OpenAPI schema validation or `oversize_body_action: log`
- `CFE-014` (HIGH): Permissive CORS (`*` + `Access-Control-Allow-Credentials: true`)
- `CFE-015` (HIGH): Missing Bot Management / Turnstile fail-closed check on inference/auth routes
- `CFE-016` (MEDIUM): Unredacted PII / Authorization headers emitted to Logpush or Tail Workers
- `CFE-017` (MEDIUM): Missing `compatibility_date` pinning or unsafe `nodejs_compat` eval
- `CFE-018` (CRITICAL): Unscoped Cloudflare API Token permissions (`Zone:*` / `Account:*`)

### Pillar III: Data Lakehouse Governance (`LKH-001`..`LKH-018`)
- `LKH-001` (CRITICAL): Unauthenticated or static-key Iceberg REST / Polaris / Unity Catalog
- `LKH-002` (CRITICAL): Missing `X-Iceberg-Access-Delegation: vended-credentials`
- `LKH-003` (HIGH): Unencrypted sensitive Lakehouse storage (missing SSE-KMS CMK / Parquet Modular Encryption)
- `LKH-004` (CRITICAL): Missing column masking or RLS on `PII`/`PHI`/`PCI` tables
- `LKH-005` (HIGH): Unbounded snapshot / `_delta_log` time-travel retention (`>30 days`)
- `LKH-006` (CRITICAL): Unconstrained table `location` prefix enabling `s3://`/`r2://` path traversal
- `LKH-007` (CRITICAL): Arbitrary Python/Scala/Java UDF execution without sandbox/signing
- `LKH-008` (HIGH): Missing immutable WORM catalog audit logging
- `LKH-009` (HIGH): Overly permissive `ALL PRIVILEGES`/`MODIFY` grants to `PUBLIC`/`all_users`
- `LKH-010` (HIGH): Unverified external dataset ingestion lacking SHA-256 lineage & poisoning checks
- `LKH-011` (HIGH): Cleartext Trino/Spark/Iceberg metadata transport (`http://` or `tls_verify=false`)
- `LKH-012` (HIGH): Missing Write-Audit-Publish (WAP) staging & commit signing on `main`
- `LKH-013` (HIGH): Delta Sharing / REST bearer token TTL `>24h` or missing IP/VPC restriction
- `LKH-014` (CRITICAL): Unmasked PII leakage into AI feature views or vector embeddings
- `LKH-015` (HIGH): Missing `aws:SourceVpc` / `aws:PrincipalOrgID` Lakehouse bucket policy
- `LKH-016` (MEDIUM): Unpinned Spark/Trino connector JARs without SHA-256 checksum
- `LKH-017` (HIGH): Unvacuumed orphan Parquet files (`remove_orphan_files` disabled or `>7 days`)
- `LKH-018` (MEDIUM): Missing `max_bytes_scanned` query Denial-of-Wallet guardrail

### Pillar IV: Cross-Plane Kill-Chain Correlators (`GCL-KC01`..`GCL-KC06`)
- `GCL-KC01`: `(CFE-007 | CFE-011) + (GPU-008 | GPU-016) + (LKH-002 | LKH-003)`
- `GCL-KC02`: `CFE-003 + (LKH-010 | LKH-012) + GPU-017`
- `GCL-KC03`: `(GPU-002 | GPU-003) + GPU-005 + (LKH-004 | LKH-014)`
- `GCL-KC04`: `(CFE-002 | CFE-008) + CFE-015 + GPU-009`
- `GCL-KC05`: `LKH-007 + (GPU-001 | GPU-004) + GPU-010`
- `GCL-KC06`: `(CFE-001 | CFE-005) + (LKH-005 | LKH-017) + LKH-008`
