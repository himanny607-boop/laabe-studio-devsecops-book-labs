# Book166 Zero-Dependency Cloud-Native Security Audit Suite

Companion production code for **Book166: eBPF Runtime, GraphQL API & Multi-Cloud IAM Security** (Python 3.11+ standard library only, zero external packages, zero bytecode pollution).

## Modules & Companion Tools

| Module | Companion SKU / Product | Tool ID | Rules | Scope |
| :--- | :--- | :--- | :--- | :--- |
| `ebpf_runtime_auditor.py` | **LS-88** (`eBPFRuntimeGuard Pro`) | `tool_173` | `EBPF-001`..`EBPF-020` | Cilium Tetragon `TracingPolicy`, BPF-LSM, kprobe/ringbuf, `CAP_BPF`, sysctl, seccomp-bpf, container escape controls |
| `graphql_api_auditor.py` | **LS-89** (`GraphQLAPIGuard Pro`) | `tool_174` | `GQL-001`..`GQL-020` | GraphQL SDL, Query Depth/Complexity/Alias/Batching, `@auth`/IDOR, Federation v2, Persisted Queries, WebSocket TLS, CSRF |
| `multicloud_iam_auditor.py` | **LS-90** (`ZeroTrustIAMGuard Pro`) | `tool_175` | `MCIAM-001`..`MCIAM-020` | AWS IAM/SCP/PermissionsBoundary, GCP IAM/WIF, Azure RBAC/Entra PIM, PassRole, OIDC `sub`/`aud`, escalation primitives |
| `ebpf_graphql_iam_gate_cli.py` | Unified 65-Rule CI/CD Gate | `tool_173`..`175` | 60 + `EGIAM-X01`..`X05` | Cross-layer attack chain correlation, deterministic SHA-256 digests, JSON, text summary, and OASIS SARIF 2.1.0 export |
| `test_ebpf_graphql_iam_suite.py` | Automated Verification Suite | `unittest` | 135+ unit tests | Positive/negative verification for all 60 single-layer rules, 5 cross-layer chains, SARIF 2.1.0 schema, and CLI exit codes |

## Quick Start (Zero Bytecode)

Always run with `PYTHONDONTWRITEBYTECODE=1 python3 -B` so no `__pycache__` or `.pyc` artifacts are created:

```bash
# Run the full unit test suite (135+ tests)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_ebpf_graphql_iam_suite.py

# Run individual pillar auditors
PYTHONDONTWRITEBYTECODE=1 python3 -B ebpf_runtime_auditor.py ./manifests/ --fail-on HIGH
PYTHONDONTWRITEBYTECODE=1 python3 -B graphql_api_auditor.py ./graphql/ --fail-on HIGH
PYTHONDONTWRITEBYTECODE=1 python3 -B multicloud_iam_auditor.py ./iam/ --fail-on HIGH

# Run the unified 65-rule CI/CD gate with JSON + OASIS SARIF 2.1.0 export
PYTHONDONTWRITEBYTECODE=1 python3 -B ebpf_graphql_iam_gate_cli.py \
  --ebpf ./manifests/ \
  --graphql ./graphql/ \
  --iam ./iam/ \
  --fail-on HIGH \
  --json-out report.json \
  --sarif-out results.sarif
```

## Exit Codes

- `0`: Gate passed (no findings at or above `--fail-on` severity threshold)
- `1`: Gate failed (one or more findings met or exceeded `--fail-on`)
- `2`: CLI usage or missing input path error
