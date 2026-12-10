# OpenTelemetry Observability PII & MCP Gateway Security — Zero-Dependency Python 3 Companion Suite

This directory contains the complete, zero-dependency Python 3 standard-library static auditing, OTLP JSON span/log PII scanning, metric cardinality risk estimation, MCP tool-schema SHA-256 pinning verification, AI agent sandbox isolation & IMDS egress inspection, cross-plane kill-chain correlation, and OASIS SARIF 2.1.0 CI/CD merge gate suite accompanying ***OpenTelemetry Observability PII & MCP Gateway Security*** (`Book233_EN`).

- **Runtime Purity**: 100% Python 3 standard library (`pip` not required, air-gapped CI ready).
- **Zero Bytecode Footprint**: Designed to execute cleanly under `PYTHONDONTWRITEBYTECODE=1 python3 -B` (`PYC_COUNT = 0`).
- **Rule Coverage**: **51 OASIS SARIF 2.1.0 Deterministic Rules** (45 single-plane rules + 6 cross-plane tri-plane kill-chain correlators).
- **Ecosystem Alignment**:
  - **`LS-139`** — OpenTelemetry & Observability PII Vault Guard Pro (`$99`, 28 rules `OTEL001`–`OTEL028`) & free browser-native evaluator **`tool_309`** (`tool_309_opentelemetry_collector_span_pii_redaction_linter.html`)
  - **`LS-140 ($129)`** — 140th Edition AI Agent Sandbox & MCP Gateway Enterprise Guard Pro (Dark-Gold Flagship `$129`, 34 rules `MCP001`–`MCP034` & Cross-Surface Attack Chain Engine `KC-001`..`KC-003`) & free browser-native evaluator **`tool_310`** (`tool_310_mcp_tool_schema_least_privilege_permission_auditor.html`)
  - **`LS-130 ($999)`** — 500-Seat Sovereign DevSecOps Master Vault (`$999`)

---

## Module Architecture

| Module | Pillar | Rules | Capabilities | Alignment |
|---|---|---|---|---|
| `otel_collector_pii_auditor.py` | Pillar I: OpenTelemetry & PII Vault | `OTEL-001`..`OTEL-015` (15) | OTel Collector YAML & K8s Operator manifest auditor + Luhn-validated `scan_otlp_payload_pii()` + deterministic `assess_cardinality_risk()` | `LS-139` (`$99`) / `tool_309` |
| `mcp_gateway_policy_auditor.py` | Pillar II: MCP Gateway & Tool Governance | `MCP-001`..`MCP-015` (15) | MCP Gateway JSON/YAML & tool catalog auditor + `canonical_tool_schema_hash()`, `verify_tool_schema_pins()`, and `evaluate_tool_least_privilege()` | `LS-140 ($129)` / `tool_310` |
| `agent_sandbox_isolation_auditor.py` | Pillar III: AI Agent Runtime Sandbox | `SBX-001`..`SBX-015` (15) | K8s Pod/NetworkPolicy/Sandbox runtime auditor + `inspect_egress_destination()` (IMDS/RFC1918/allowlist) + `scan_prompt_injection_and_dlp()` | `LS-140 ($129)` / `LS-130 ($999)` |
| `unified_otel_mcp_sarif_gate.py` | Pillar IV: Cross-Plane Correlator & Gate | `OM-KC01`..`OM-KC06` (6) + 45 = **51 SARIF IDs** | Multi-plane boolean kill-chain correlation (Lethal Trifecta, Telemetry PII Side-Channel, Rug-Pull to IMDS), OASIS SARIF 2.1.0 emission, fail-closed CI/CD gate (`exit 0` / `exit 2`) | `LS-130 ($999)` |
| `test_otel_mcp_security_suite.py` | Verification Suite | **309 independent unit tests** | Positive & negative tests for all 45 rules, OTLP PII scanner, cardinality estimator, SHA-256 pinning, IMDS/DLP helpers, all 6 kill-chains, SARIF 2.1.0 schema, CLI exit codes, AST stdlib purity & zero-bytecode checks | Full Suite |

---

## Quickstart CLI Commands

### 1. Run the Full Deterministic Verification Suite (`PYC_COUNT = 0`)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_otel_mcp_security_suite.py
```

### 2. Run the Unified Fail-Closed CI/CD SARIF 2.1.0 Gate

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_otel_mcp_sarif_gate.py \
  /path/to/agentic-observability-platform \
  --fail-on HIGH \
  --sarif-out reports/otel-mcp-sandbox.sarif
```

- **Exit Code `0` (`PASSED`)**: Zero single-plane findings `>= --fail-on` AND zero active `OM-KC01..OM-KC06` cross-plane kill-chains.
- **Exit Code `2` (`BLOCKED`)**: Any blocking finding, any active cross-plane kill-chain (unless `--allow-kill-chains` is set), or invalid target path.

### 3. Run Individual Pillar Auditors

```bash
# Pillar I: OpenTelemetry Collector & PII Vault (LS-139 / tool_309)
PYTHONDONTWRITEBYTECODE=1 python3 -B otel_collector_pii_auditor.py ./platform/otel --fail-on HIGH --json

# Pillar II: MCP Gateway & Tool-Schema Pinning (LS-140 ($129) / tool_310)
PYTHONDONTWRITEBYTECODE=1 python3 -B mcp_gateway_policy_auditor.py ./platform/mcp --fail-on HIGH --json

# Pillar III: AI Agent Runtime Sandbox & Egress Containment (LS-140 ($129))
PYTHONDONTWRITEBYTECODE=1 python3 -B agent_sandbox_isolation_auditor.py ./platform/sandboxes --fail-on HIGH --json
```

### 4. Use Built-In Zero-Dependency Helpers

```python
from otel_collector_pii_auditor import scan_otlp_payload_pii, assess_cardinality_risk
from mcp_gateway_policy_auditor import canonical_tool_schema_hash, verify_tool_schema_pins
from agent_sandbox_isolation_auditor import inspect_egress_destination, scan_prompt_injection_and_dlp

pii_hits = scan_otlp_payload_pii({"resourceSpans": [{"attr": "ssn=123-45-6789"}]})
card = assess_cardinality_risk("agent_tool_calls_total", {"tool_name": 12, "status": 3})

tool = {"name": "read_ticket", "description": "Fetch support ticket", "inputSchema": {"type": "object", "additionalProperties": False}}
pin = canonical_tool_schema_hash(tool)
pin_report = verify_tool_schema_pins([tool], {"read_ticket": pin})

egress = inspect_egress_destination("http://169.254.169.254/latest/meta-data/")
dlp = scan_prompt_injection_and_dlp("Summarize weekly telemetry health metrics.")
```

---

## Complete 51-Rule Catalog & Compliance Matrix

### Pillar I — OpenTelemetry Collector & PII Vault Rules (`OTEL-001`..`OTEL-015`)

| Rule ID | Severity | CWE | Compliance | LS-139 Mapping | Summary |
|---|---|---|---|---|---|
| `OTEL-001` | CRITICAL | CWE-319 | SOC2-CC6.7 / HIPAA / GDPR | `LS-139:OTEL001` | OTLP receiver exposed on `0.0.0.0` without TLS or `tls.insecure: true` |
| `OTEL-002` | HIGH | CWE-306 | SOC2-CC6.1 / NIST 800-207 | `LS-139:OTEL003` | OTLP receiver missing authentication extension or mTLS `client_ca_file` |
| `OTEL-003` | CRITICAL | CWE-319 | SOC2-CC6.7 / HIPAA / GDPR | `LS-139:OTEL005` | OTLP exporter transmits telemetry over plaintext `http://` or `tls.insecure: true` |
| `OTEL-004` | CRITICAL | CWE-359 | GDPR-Art.25 / HIPAA / SOC2 | `LS-139:OTEL007` | Active traces or logs pipeline omits `redaction` or OTTL `transform` PII scrubber |
| `OTEL-005` | HIGH | CWE-200 | GDPR-Art.25 / PCI-DSS | `LS-139:OTEL009` | `redaction` processor permits `allow_all_keys: true` or omits `blocked_values` |
| `OTEL-006` | HIGH | CWE-532 | SOC2-CC6.1 / GDPR-Art.32 | `LS-139:OTEL011` | `debug` or `logging` exporter uses `verbosity: detailed` in production |
| `OTEL-007` | HIGH | CWE-770 | SOC2-A1.2 / NIST CSF | `LS-139:OTEL013` | Pipeline fails to place `memory_limiter` as the first processor |
| `OTEL-008` | MEDIUM | CWE-400 | SOC2-A1.2 | `LS-139:OTEL015` | Missing `batch` processor or oversized `queue_size > 5000` / `send_batch_max_size > 8192` |
| `OTEL-009` | HIGH | CWE-400 | SOC2-A1.2 / FinOps | `LS-139:OTEL017` | High-cardinality attributes (`user_id`, `db.statement`, etc.) promoted without delete/hash |
| `OTEL-010` | CRITICAL | CWE-798 | SOC2-CC6.1 / PCI-DSS | `LS-139:OTEL019` | Hardcoded API key, AWS key, or Bearer token embedded directly in Collector YAML |
| `OTEL-011` | HIGH | CWE-942 | SOC2-CC6.6 / OWASP API8 | `LS-139:OTEL021` | Wildcard CORS `allowed_origins: ["*"]` on OTLP HTTP receiver |
| `OTEL-012` | MEDIUM | CWE-200 | SOC2-CC6.6 / CIS K8s | `LS-139:OTEL023` | Diagnostic extensions (`pprof`, `zpages`, `health_check`) bound to `0.0.0.0` |
| `OTEL-013` | HIGH | CWE-250 | CIS K8s 5.2 / SOC2-CC6.1 | `LS-139:OTEL025` | OTel Collector Kubernetes workload runs privileged/root or mounts hostPath writable |
| `OTEL-014` | MEDIUM | CWE-532 | SOC2-CC6.1 / GDPR-Art.5 | `LS-139:OTEL027` | `filelog` receiver omits `exclude` filters for `kube-system`/vault/secret log paths |
| `OTEL-015` | HIGH | CWE-311 | HIPAA / SOC2-CC7.2 | `LS-139:OTEL028` | Unencrypted `/tmp` `file_storage` queue or `tail_sampling` omitting error/security policies |

### Pillar II — MCP Gateway & Tool-Schema Governance Rules (`MCP-001`..`MCP-015`)

| Rule ID | Severity | CWE | Compliance | LS-140 Mapping | Summary |
|---|---|---|---|---|---|
| `MCP-001` | CRITICAL | CWE-319 | SOC2-CC6.7 / NIST AI RMF | `LS-140:MCP001` | MCP SSE/Streamable-HTTP transport exposed over plaintext HTTP or `0.0.0.0` without TLS |
| `MCP-002` | CRITICAL | CWE-306 | SOC2-CC6.1 / OWASP LLM06 | `LS-140:MCP003` | MCP Gateway endpoint disables auth (`mode: none` / `require_auth: false`) |
| `MCP-003` | CRITICAL | CWE-345 | NIST AI RMF / EU AI Act | `LS-140:MCP006` | Tool schemas lack SHA-256 pinning or fail digest verification (rug-pull exposure) |
| `MCP-004` | CRITICAL | CWE-269 | SOC2-CC6.3 / OWASP LLM06 | `LS-140:MCP008` | Wildcard `*` in `allowed_tools` or `admin:all` OAuth scope |
| `MCP-005` | CRITICAL | CWE-862 | EU AI Act Art.14 / LLM06 | `LS-140:MCP011` | Destructive/mutating MCP tool omits mandatory Human-in-the-Loop (`require_hitl: true`) |
| `MCP-006` | HIGH | CWE-20 | OWASP API8 / NIST AI RMF | `LS-140:MCP014` | Tool `inputSchema` allows `additionalProperties: true` or unbounded string parameters |
| `MCP-007` | CRITICAL | CWE-74 | OWASP LLM01 / EU AI Act | `LS-140:MCP017` | Tool description contains prompt-injection, hidden tags, or cross-tool shadowing |
| `MCP-008` | HIGH | CWE-770 | SOC2-A1.2 / OWASP LLM10 | `LS-140:MCP019` | Missing rate limiting or excessive tool execution timeout (`timeout_ms > 30000`) |
| `MCP-009` | HIGH | CWE-798 | SOC2-CC6.1 / PCI-DSS | `LS-140:MCP021` | Static downstream bearer token or API secret hardcoded in MCP server config |
| `MCP-010` | CRITICAL | CWE-22 | SOC2-CC6.1 / GDPR-Art.32 | `LS-140:MCP024` | `tenant_isolation: false` or traversal-prone `file://` URI template |
| `MCP-011` | HIGH | CWE-829 | SLSA v1.0 / SOC2-CC8.1 | `LS-140:MCP026` | Unpinned third-party MCP server launch via `npx -y`, `uvx`, or `:latest` |
| `MCP-012` | HIGH | CWE-346 | OWASP API8 / SOC2-CC6.6 | `LS-140:MCP028` | Disabled Origin header check (`validate_origin: false`) or wildcard CORS (DNS rebinding) |
| `MCP-013` | HIGH | CWE-732 | OWASP LLM06 / SOC2-CC6.3 | `LS-140:MCP030` | Uncapped MCP sampling without consent or sensitive host roots (`/`, `/etc`, `~/.ssh`) |
| `MCP-014` | MEDIUM | CWE-778 | SOC2-CC7.2 / HIPAA / AI Act | `LS-140:MCP032` | MCP audit logging disabled or records unredacted tool arguments |
| `MCP-015` | HIGH | CWE-290 | RFC 8707 / SOC2-CC6.1 | `LS-140:MCP034` | OAuth 2.1 PKCE or RFC 8707 Resource Indicator audience validation disabled |

### Pillar III — AI Agent Runtime Sandbox Isolation Rules (`SBX-001`..`SBX-015`)

| Rule ID | Severity | CWE | Compliance | LS-140 Mapping | Summary |
|---|---|---|---|---|---|
| `SBX-001` | CRITICAL | CWE-250 | CIS K8s / NIST AI RMF | `LS-140:SBX001` | Shared-kernel `runc` instead of `gvisor` / `kata` / `firecracker` microVM isolation |
| `SBX-002` | CRITICAL | CWE-250 | CIS K8s 5.2 / SOC2-CC6.1 | `LS-140:SBX002` | Sandbox executes privileged, as UID 0 root, or allows privilege escalation |
| `SBX-003` | HIGH | CWE-732 | CIS K8s 5.2 / SOC2-CC6.1 | `LS-140:SBX003` | Writable root filesystem or fails to drop `ALL` Linux capabilities |
| `SBX-004` | HIGH | CWE-265 | CIS K8s 5.7 / NIST 800-190 | `LS-140:SBX004` | Missing or `Unconfined` `seccompProfile` on agent runtime |
| `SBX-005` | CRITICAL | CWE-250 | CIS K8s 5.2 / SOC2-CC6.1 | `LS-140:SBX005` | Shared host namespaces (`hostNetwork`/`hostPID`/`hostIPC`) or container socket mounts |
| `SBX-006` | CRITICAL | CWE-918 | CIS AWS / OWASP API7 | `LS-140:SBX006` | Cloud IMDS (`169.254.169.254`) egress not explicitly blocked |
| `SBX-007` | CRITICAL | CWE-284 | NIST 800-207 / OWASP LLM06 | `LS-140:SBX007` | Unrestricted `0.0.0.0/0` internet egress from AI agent sandbox |
| `SBX-008` | HIGH | CWE-250 | CIS K8s 5.1 / SOC2-CC6.1 | `LS-140:SBX008` | Kubernetes ServiceAccount token auto-mounted inside agent sandbox |
| `SBX-009` | HIGH | CWE-770 | SOC2-A1.2 / OWASP LLM10 | `LS-140:SBX009` | Missing CPU/memory/PID resource limits or execution timeout `> 120s` |
| `SBX-010` | CRITICAL | CWE-74 | OWASP LLM01 / EU AI Act | `LS-140:SBX010` | Prompt-injection structural delimiters disabled for untrusted content |
| `SBX-011` | HIGH | CWE-200 | GDPR / HIPAA / OWASP LLM02 | `LS-140:SBX011` | Agent output DLP / outbound secret & PII scanner disabled |
| `SBX-012` | HIGH | CWE-668 | SOC2-CC6.1 / GDPR-Art.32 | `LS-140:SBX012` | Non-ephemeral sandbox reused across sessions or tenants |
| `SBX-013` | HIGH | CWE-798 | SOC2-CC6.1 / PCI-DSS | `LS-140:SBX013` | Sandbox inherits host environment variables or embeds static secrets |
| `SBX-014` | MEDIUM | CWE-778 | SOC2-CC7.2 / EU AI Act | `LS-140:SBX014` | Sandbox syscall/egress telemetry or DNS query logging disabled |
| `SBX-015` | HIGH | CWE-835 | OWASP LLM06 / LLM10 | `LS-140:SBX015` | Unbounded autonomous loop (`max_steps > 25`) or recursive sub-agent spawning |

### Pillar IV — Cross-Plane Kill-Chain Correlators (`OM-KC01`..`OM-KC06`)

| Chain ID | Severity | Correlated Clauses | Attack Path Stopped |
|---|---|---|---|
| `OM-KC01` | CRITICAL | (`SBX-010`/`MCP-007`) AND (`MCP-004`/`MCP-005`) AND (`SBX-007`/`SBX-011`) | **The Lethal Trifecta**: Untrusted Prompt/Tool Input → Privileged MCP Tool → Unrestricted Egress Exfiltration |
| `OM-KC02` | CRITICAL | (`OTEL-004`/`005`/`006`) AND (`OTEL-001`/`003`/`012`) AND (`MCP-014`/`SBX-011`) | **Observability PII Side-Channel**: Unredacted Agent/MCP Payloads → Plaintext/Exposed OTel Pipeline Exfiltration |
| `OM-KC03` | CRITICAL | (`MCP-003`/`MCP-011`) AND (`SBX-001`/`002`/`005`) AND (`SBX-006`/`SBX-008`) | **MCP Rug-Pull to IMDS Theft**: Mutable MCP Package → Weak Container Breakout → Cloud IMDS / K8s SA Token Theft |
| `OM-KC04` | CRITICAL | (`MCP-001`/`002`/`015`) AND (`MCP-010`/`012`/`013`) AND (`OTEL-010`/`MCP-009`) | **Confused-Deputy Cross-Tenant Takeover**: Unauthenticated/Replayed MCP → Traversal/Origin Bypass → Static Secret Harvest |
| `OM-KC05` | HIGH | (`OTEL-007`/`009`/`015`) AND (`MCP-008`/`SBX-009`/`015`) AND (`MCP-014`/`SBX-014`) | **Telemetry Blindness & Stealth Amplification**: Runaway Agent Loops → Collector OOM/Cardinality Drop → Blind SOC |
| `OM-KC06` | CRITICAL | (`OTEL-013`/`OTEL-014`) AND (`SBX-012`/`SBX-013`) AND (`OTEL-004`/`OTEL-010`) | **Host OTel Scrape to Sandbox Secrets**: Privileged DaemonSet `filelog` → Reused Sandbox Env/Logs → Shared Unredacted Store |

---

## GitHub Actions Fail-Closed CI/CD Snippet

```yaml
name: OTel PII & MCP Gateway SARIF 2.1.0 Gate
on: [pull_request, push]

jobs:
  otel-mcp-sandbox-gate:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Run Unified OTel PII & MCP Gateway Gate (LS-139 / LS-140 / LS-130)
        env:
          PYTHONDONTWRITEBYTECODE: "1"
        run: |
          python3 -B code_samples/unified_otel_mcp_sarif_gate.py . \
            --fail-on HIGH \
            --sarif-out otel-mcp-sandbox.sarif
      - name: Upload OASIS SARIF 2.1.0 Results
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: otel-mcp-sandbox.sarif
```
