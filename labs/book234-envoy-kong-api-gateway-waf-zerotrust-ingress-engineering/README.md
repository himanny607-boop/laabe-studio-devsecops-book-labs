# Envoy, Kong API Gateway, Cloud WAF & Zero-Trust Ingress Engineering — Zero-Dependency Python 3 Security Suite

Companion engineering toolkit for **Book234_EN: _Envoy, Kong API Gateway, WAF & Zero-Trust Ingress Engineering_** (Laabe Studio).

## Key Properties

- **100% Python 3 Standard Library Only** — Zero `pip` installs, zero external dependencies, deterministic offline execution suitable for air-gapped CI/CD runners and regulated pipelines.
- **51 Deterministic Security & Resilience Rules**:
  - **Pillar I (`envoy_kong_gateway_auditor.py`)**: `EKG-001`–`EKG-015` (Envoy Proxy & Kong API Gateway TLS, upstream mTLS + SAN pinning, path normalization, XFF trust boundaries, Admin API isolation, token-bucket burst calculator `compute_token_bucket_burst()`, circuit breakers, outlier detection, CORS, access logging).
  - **Pillar II (`cloud_waf_jwt_policy_auditor.py`)**: `WAF-001`–`WAF-015` (AWS WAFv2 / Cloudflare / ModSecurity enforcement, OWASP CRS, oversize payload anti-bypass, JSON/XML body inspection, edge rate-based DDoS, bot defense, JWT `alg: none` & key-confusion protection, HTTPS JWKS, HSTS, CSP, clickjacking & PII log redaction).
  - **Pillar III (`k8s_ingress_hpa_resilience_auditor.py`)**: `ING-001`–`ING-015` (Kubernetes Ingress & Gateway API TLS, snippet injection ban, default-deny NetworkPolicies, ReferenceGrant scoping, LoadBalancer direct-to-origin WAF lock-down, HPA `maxReplicas`/scaleUp/scaleDown Economic-DoS ceilings, Karpenter/Cluster Autoscaler caps, plus `model_hpa_burst_cost()`).
  - **Pillar IV (`unified_ingress_waf_sarif_gate.py`)**: `IW-KC01`–`IW-KC06` (6 cross-plane ingress kill chains + OASIS SARIF 2.1.0 generator + fail-closed CI/CD gate returning `exit 0` or `exit 2`).

## Ecosystem Alignment

- **LS-141 (`$89`)**: _API Gateway (Kong / Envoy) & Cloud WAF Policy Guard Pro — Zero-Dep Ingress CLI_ (`GW001`–`GW028`).
- **`tool_311`**: `tool_311_envoy_kong_api_gateway_rate_limit_burst_calculator.html` (interactive token-bucket burst concurrency modeler matching `compute_token_bucket_burst()`).
- **`tool_313`**: `tool_313_kubernetes_hpa_cluster_autoscaler_monthly_cost_modeler.html` (interactive HPA & Cluster Autoscaler Economic-DoS cost modeler matching `model_hpa_burst_cost()`).
- **LS-130 (`$999`)**: _500-Seat Sovereign DevSecOps Master Vault_ (enterprise multi-team governance & compliance rollouts).

## Quick Verification

Always run without writing `.pyc` bytecode artifacts:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_ingress_waf_security_suite.py
```

## CLI Examples

```bash
# 1. Run Token-Bucket Burst Calculation (aligned with tool_311)
PYTHONDONTWRITEBYTECODE=1 python3 -B envoy_kong_gateway_auditor.py \
  --burst-calc --tokens-per-fill 200 --max-tokens 600 --spike-rps 1200 --downstream-max-rps 900

# 2. Run HPA / Cluster Autoscaler Economic-DoS Cost Model (aligned with tool_313)
PYTHONDONTWRITEBYTECODE=1 python3 -B k8s_ingress_hpa_resilience_auditor.py \
  --cost-model --baseline-rps 250 --attack-rps 6000 --max-replicas 60 --cluster-max-nodes 20

# 3. Run Unified 51-Rule Fail-Closed SARIF 2.1.0 Gate
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_ingress_waf_sarif_gate.py \
  --bundle stack.json --sarif-out ingress_waf.sarif --fail-on HIGH
```
