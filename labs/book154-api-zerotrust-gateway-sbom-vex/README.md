# Book154 Code Samples — Zero-Dependency Python 3.11+ API Zero-Trust & SBOM/VEX Audit Suite

Companion reference implementation for **《API Zero-Trust Gateway & SBOM/VEX Supply-Chain Handbook》 (Book154)**, integrated with platform toolchains **`LS-80` / `LS-81`** and **`tool_150` / `tool_151`**.

## Architecture & Toolchain Alignment

| Module | Companion Reference | Scope & Standards |
|---|---|---|
| `openapi_zerotrust_auditor.py` | `LS-80` / `tool_150` | OpenAPI 3.0/3.1 JSON & built-in YAML subset parser; 18 rules across OWASP API Security Top 10 (2023); 0–100 Zero-Trust score |
| `kong_gateway_auditor.py` | `LS-80` / `tool_150` | Kong declarative (`decK`) JSON & YAML parser; Global -> Service -> Route plugin inheritance; 16 edge hardening rules (mTLS, JWT, CORS, SSRF, Admin API, telemetry redaction) |
| `sbom_vex_auditor.py` | `LS-81` / `tool_151` | Native CycloneDX 1.4/1.5 & SPDX 2.2/2.3 JSON; NTIA Minimum Elements (7 criteria); SHA-256+ hash checks; `purl` parser; dependency graph analysis; license policy; OpenVEX v0.2.0 4-state anti-forgery state machine |
| `api_sbom_gate_cli.py` | `LS-80` + `LS-81` / `tool_150` + `tool_151` | Unified CLI (`audit-openapi`, `audit-kong`, `audit-sbom`, `audit-all`, `sarif`); OASIS SARIF 2.1.0 JSON & Markdown executive summary; deterministic CI exit codes (`0` pass, `2` policy block, `1` runtime error) |
| `test_api_zerotrust_sbom_suite.py` | Full Suite Verification | 110+ `unittest` test cases covering positive/negative rule logic, YAML/JSON parsing, inheritance, VEX anti-forgery, SARIF 2.1.0 schema, and CLI exit codes |

## Zero External Dependencies

Every script requires **only Python 3.11+ standard library** (`json`, `re`, `ipaddress`, `urllib.parse`, `dataclasses`, `hashlib`, `argparse`, `datetime`, `collections`, `pathlib`, `unittest`). No `PyYAML`, `jsonschema`, `requests`, or third-party wheel installation is required—making the suite suitable for air-gapped CI runners and hardened supply-chain environments.

## Quickstart CLI Examples

Run without writing `.pyc` bytecode artifacts:

```bash
# 1. Audit an OpenAPI 3.1 contract (JSON or YAML)
PYTHONDONTWRITEBYTECODE=1 python3 -B api_sbom_gate_cli.py \
  audit-openapi ./openapi.yaml --format markdown --fail-on high

# 2. Audit a Kong decK declarative gateway configuration
PYTHONDONTWRITEBYTECODE=1 python3 -B api_sbom_gate_cli.py \
  audit-kong ./kong.yaml --require-upstream-mtls --format json --fail-on high

# 3. Audit a CycloneDX 1.5 or SPDX 2.3 SBOM with OpenVEX v0.2.0 & CVE advisories
PYTHONDONTWRITEBYTECODE=1 python3 -B api_sbom_gate_cli.py \
  audit-sbom ./sbom.cdx.json --vex ./release.openvex.json \
  --advisories ./advisories.json --format markdown --fail-on critical

# 4. Run all three engines together and emit a unified Markdown summary
PYTHONDONTWRITEBYTECODE=1 python3 -B api_sbom_gate_cli.py \
  audit-all --openapi ./openapi.yaml --kong ./kong.yaml \
  --sbom ./sbom.cdx.json --vex ./release.openvex.json \
  --format markdown --fail-on high

# 5. Export OASIS SARIF 2.1.0 for GitHub Code Scanning / GitLab SAST
PYTHONDONTWRITEBYTECODE=1 python3 -B api_sbom_gate_cli.py \
  sarif --openapi ./openapi.yaml --kong ./kong.yaml \
  --sbom ./sbom.cdx.json --vex ./release.openvex.json \
  --output ./results.sarif.json --fail-on high
```

## CI Exit Code Contract

- `0`: Audit succeeded and zero findings met or exceeded `--fail-on`.
- `2`: Audit succeeded, but one or more findings met or exceeded `--fail-on` (`critical`, `high`, `medium`, `low`).
- `1`: Input file missing, malformed JSON/YAML/SBOM/VEX schema, or invalid CLI invocation.

## Running the Unit Test Suite

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
