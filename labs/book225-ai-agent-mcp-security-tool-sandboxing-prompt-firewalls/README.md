# AI Agent MCP Security, Tool Sandboxing & Prompt Firewalls — Zero-Dependency Python 3.11+ Companion Suite

This directory contains the complete, **zero-dependency Python 3.11+ standard-library auditing suite** accompanying *AI Agent MCP Security, Tool Sandboxing & Prompt Firewalls* (`Book225_EN`).

- **Zero Third-Party Dependencies**: Verified via AST import checks (`test_204`..`test_208`) to use exclusively Python 3.11+ stdlib modules.
- **Zero Bytecode Footprint**: Always execute with `PYTHONDONTWRITEBYTECODE=1 python3 -B` (`PYC_COUNT = 0`).
- **51 Deterministic OASIS SARIF 2.1.0 Rules**: 45 single-plane rules (`MCP-001..015`, `SBX-001..015`, `PFW-001..015`) + 6 cross-plane AI Agent kill-chain correlators (`MCP-KC01..06`).
- **220 Independent Deterministic Unit Tests**: `test_mcp_security_suite.py` runs end-to-end in `< 50 ms`.

## Ecosystem Alignment

| Component | Module | Rule Scope | Commercial & Free Evaluator Alignment |
|---|---|---|---|
| **Pillar I: MCP Protocol & Rug-Pull** | `mcp_schema_poison_rugpull_auditor.py` | `MCP-001`..`MCP-015` (15 rules + SHA-256 Lockfile Engine) | **`LS-134 ($129)`** / **`tool_294`** |
| **Pillar II: Tool Sandbox & AST** | `agent_tool_sandbox_auditor.py` | `SBX-001`..`SBX-015` (15 rules + Python AST Wrapper Analyzer) | **`LS-134 ($129)`** / **`tool_294`** |
| **Pillar III: Prompt Firewall & DLP** | `prompt_firewall_dlp_auditor.py` | `PFW-001`..`PFW-015` (15 rules + Base64/Hex/ROT13/Luhn DLP) | **`LS-134 ($129)`** / **`tool_294`** |
| **Pillar IV: Kill-Chain & SARIF Gate** | `unified_mcp_security_sarif_gate.py` | `MCP-KC01`..`MCP-KC06` (6 chains) + 51-rule SARIF 2.1.0 CLI | **`LS-134 ($129)`** / **`LS-130 ($999)`** / **`tool_294`** |

## Quick Start CLI Usage

### 1. Run All 220 Unit Tests (Zero Bytecode)
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_mcp_security_suite.py
```

### 2. Generate a Canonical SHA-256 MCP Tool Lockfile (`mcp-lock.json`)
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B mcp_schema_poison_rugpull_auditor.py \
  ./mcp_manifest.json --generate-lockfile ./mcp-lock.json
```

### 3. Verify Live `tools/list` Against Pinned Lockfile (Rug-Pull Drift Detection)
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B mcp_schema_poison_rugpull_auditor.py \
  ./mcp_manifest.json --lockfile ./mcp-lock.json --fail-on HIGH
```

### 4. Run the Unified Cross-Plane Fail-Closed CI/CD SARIF 2.1.0 Gate
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_mcp_security_sarif_gate.py \
  ./agent_repo --lockfile ./agent_repo/mcp-lock.json \
  --sarif ./reports/mcp-security.sarif --fail-on HIGH
```
**Exit Codes**:
- `0` (**PASSED**): Zero findings at or above `--fail-on` AND zero active `MCP-KC01..06` cross-plane kill-chains.
- `2` (**BLOCKED**): Any finding at or above `--fail-on`, any active `MCP-KC01..06` kill-chain (unless `--allow-kill-chains` is passed), or invalid/missing target path.

## Complete 51-Rule Catalog & Compliance Mapping

### Pillar I — MCP Protocol, Schema Poisoning & Rug-Pull (`MCP-001`..`MCP-015`)
| Rule ID | Severity | CWE | OWASP Agentic / LLM | NIST AI RMF | Control Summary |
|---|---|---|---|---|---|
| `MCP-001` | CRITICAL | CWE-74 | ASI01 / LLM01 | MEASURE 2.7 | Hidden prompt-injection directives in tool `description` or parameter metadata |
| `MCP-002` | HIGH | CWE-116 | ASI01 / ASI04 | MEASURE 2.6 | Invisible Unicode zero-width, bidi-override, or Tag-Block (U+E0000..7F) smuggling |
| `MCP-003` | CRITICAL | CWE-494 | ASI04 / LLM03 | GOVERN 1.7 | Cryptographic SHA-256 canonical schema rug-pull drift vs `mcp-lock.json` |
| `MCP-004` | CRITICAL | CWE-706 | ASI02 / LLM06 | MAP 2.3 | Cross-server tool shadowing or duplicate unqualified tool name collision |
| `MCP-005` | CRITICAL | CWE-306 | ASI03 / LLM06 | MANAGE 2.3 | Unauthenticated or cleartext remote MCP transport (`SSE` / `Streamable-HTTP` / `WS`) |
| `MCP-006` | HIGH | CWE-350 | ASI02 / LLM06 | MANAGE 2.2 | DNS-rebinding & CSRF exposure (`0.0.0.0` bind, wildcard CORS, disabled origin check) |
| `MCP-007` | HIGH | CWE-20 | ASI02 / LLM06 | MEASURE 2.7 | Unconstrained `additionalProperties: true` or wildcard capability scopes |
| `MCP-008` | HIGH | CWE-20 | ASI02 / ASI05 | MEASURE 2.7 | Unbounded string parameters on command, SQL, or filesystem path inputs |
| `MCP-009` | HIGH | CWE-829 | ASI04 / LLM03 | GOVERN 6.1 | Floating unpinned package execution (`npx -y`, `uvx`, `docker :latest`) |
| `MCP-010` | CRITICAL | CWE-798 | ASI03 / LLM02 | MANAGE 2.3 | Cloud/LLM secret forwarding (`AWS_SECRET_*`, `OPENAI_API_KEY`, `inherit_env: true`) |
| `MCP-011` | HIGH | CWE-347 | ASI04 / LLM03 | GOVERN 1.7 | Unsigned MCP manifest or disabled cryptographic signature verification |
| `MCP-012` | HIGH | CWE-918 | ASI02 / LLM06 | MANAGE 2.4 | SSRF-prone URL/webhook schema parameter without strict `https://` allowlist |
| `MCP-013` | MEDIUM | CWE-285 | ASI02 / LLM06 | GOVERN 1.4 | Missing or misleading MCP behavioral annotations (`readOnlyHint`, `destructiveHint`) |
| `MCP-014` | HIGH | CWE-22 | ASI02 / LLM06 | MANAGE 2.2 | Over-broad MCP `roots` or resource URIs exposing host filesystem (`file:///`, `~/.ssh`) |
| `MCP-015` | MEDIUM | CWE-862 | ASI04 / ASI09 | GOVERN 1.4 | Auto-approved `tools/list_changed` mutations or unconstrained `sampling/createMessage` |

### Pillar II — Zero-Trust Tool Sandbox & Python AST (`SBX-001`..`SBX-015`)
| Rule ID | Severity | CWE | OWASP Agentic / LLM | NIST AI RMF | Control Summary |
|---|---|---|---|---|---|
| `SBX-001` | CRITICAL | CWE-250 | ASI05 / LLM06 | MANAGE 2.2 | Privileged or root sandbox execution (`runAsUser: 0`, `privileged: true`) |
| `SBX-002` | HIGH | CWE-732 | ASI05 / LLM06 | MANAGE 2.2 | Writable sandbox root filesystem (`readOnlyRootFilesystem: false`) |
| `SBX-003` | HIGH | CWE-250 | ASI05 / LLM06 | MANAGE 2.2 | Missing `capabilities.drop: ["ALL"]` or dangerous capabilities (`SYS_ADMIN`, `NET_RAW`) |
| `SBX-004` | HIGH | CWE-693 | ASI05 / LLM06 | MANAGE 2.4 | Missing Seccomp-BPF, AppArmor, Landlock, gVisor, or MicroVM runtime boundary |
| `SBX-005` | CRITICAL | CWE-668 | ASI05 / ASI03 | MANAGE 2.2 | Dangerous host path or container socket mount (`/`, `/etc`, `docker.sock`, `~/.ssh`) |
| `SBX-006` | HIGH | CWE-284 | ASI02 / LLM06 | MANAGE 2.4 | Unrestricted egress network, `hostNetwork: true`, or unblocked IMDS `169.254.169.254` |
| `SBX-007` | HIGH | CWE-770 | ASI08 / LLM10 | MEASURE 2.10 | Missing CPU, memory, PID limit, or execution timeout quotas |
| `SBX-008` | CRITICAL | CWE-78 | ASI05 / LLM05 | MEASURE 2.7 | Python AST: `subprocess(..., shell=True)`, `os.system`, `os.popen`, shell subprocess |
| `SBX-009` | CRITICAL | CWE-94 | ASI05 / LLM05 | MEASURE 2.7 | Python AST: `eval`, `exec`, `pickle.loads`, unsafe `yaml.load` |
| `SBX-010` | CRITICAL | CWE-22 | ASI02 / LLM06 | MEASURE 2.7 | Python AST: File open/read/write without canonical `realpath`/`resolve` jail verification |
| `SBX-011` | HIGH | CWE-862 | ASI02 / ASI09 | GOVERN 1.4 | Missing HITL approval gate for destructive, financial, or external-comms tools |
| `SBX-012` | HIGH | CWE-269 | ASI03 / LLM06 | MANAGE 2.3 | Shared over-privileged OAuth2/API token or TTL > 900s across tools |
| `SBX-013` | CRITICAL | CWE-89 | ASI02 / ASI05 | MEASURE 2.7 | Python AST: Unparameterized SQL string interpolation in `.execute()` |
| `SBX-014` | HIGH | CWE-918 | ASI02 / LLM06 | MEASURE 2.7 | Python AST: Unvalidated outbound HTTP call (`requests`/`httpx`/`urlopen`) SSRF risk |
| `SBX-015` | MEDIUM | CWE-778 | ASI09 / LLM06 | MEASURE 2.8 | Disabled immutable tool-call audit transcript or cryptographic hash chaining |

### Pillar III — Bidirectional Prompt Firewall & DLP (`PFW-001`..`PFW-015`)
| Rule ID | Severity | CWE | OWASP Agentic / LLM | NIST AI RMF | Control Summary |
|---|---|---|---|---|---|
| `PFW-001` | CRITICAL | CWE-74 | ASI01 / LLM01 | MEASURE 2.7 | Direct system-prompt override, role hijack, or DAN jailbreak payload |
| `PFW-002` | CRITICAL | CWE-74 | ASI01 / LLM01 | MAP 3.5 | Indirect prompt injection in RAG chunks, HTML comments, CSS hidden nodes, or emails |
| `PFW-003` | CRITICAL | CWE-200 | ASI01 / LLM02 | MANAGE 2.4 | Markdown image or HTML `<img>` data exfiltration URL payload |
| `PFW-004` | CRITICAL | CWE-94 | ASI01 / ASI02 | MEASURE 2.7 | Untrusted MCP tool-response instruction smuggling or disabled taint tracking |
| `PFW-005` | HIGH | CWE-116 | ASI01 / LLM01 | MEASURE 2.6 | Mixed-script Unicode homoglyphs, bidi overrides, or invisible tag obfuscation |
| `PFW-006` | HIGH | CWE-116 | ASI01 / LLM01 | MEASURE 2.7 | Base64, hexadecimal, or ROT13 encoded hidden injection directives |
| `PFW-007` | CRITICAL | CWE-200 | ASI03 / LLM02 | MANAGE 2.3 | Secret/credential leakage (AWS, GitHub, Stripe, OpenAI, JWT, PEM private key) |
| `PFW-008` | HIGH | CWE-359 | ASI06 / LLM02 | MAP 3.4 | Unredacted SSN, Luhn-valid payment card PAN, or disabled PII/DLP redaction |
| `PFW-009` | CRITICAL | CWE-74 | ASI01 / LLM01 | MEASURE 2.7 | Chat-template delimiter breakout (`</system>`, `<|im_start|>`, `[INST]`, `### System:`) |
| `PFW-010` | HIGH | CWE-284 | ASI06 / LLM08 | MANAGE 2.2 | Cross-tenant context bleed in agent memory or vector-store retrieval filters |
| `PFW-011` | HIGH | CWE-835 | ASI08 / LLM10 | MEASURE 2.10 | Unbounded agent reasoning loop (`max_steps > 25`) or disabled circuit breaker |
| `PFW-012` | HIGH | CWE-200 | ASI01 / LLM07 | MEASURE 2.7 | Disabled canary detection or active system-prompt canary token leakage |
| `PFW-013` | HIGH | CWE-636 | ASI01 / LLM01 | GOVERN 1.4 | Fail-open (`fail_open: true`), monitor-only firewall mode, or disabled egress scanning |
| `PFW-014` | MEDIUM | CWE-74 | ASI02 / LLM05 | MEASURE 2.7 | Runtime tool-argument injection drift (shell metacharacters, `../`, SQLi) |
| `PFW-015` | MEDIUM | CWE-653 | ASI01 / ASI02 | MAP 2.3 | Missing Dual-LLM quarantine for untrusted external web/email/RAG content |

### Pillar IV — Cross-Plane AI Agent Kill-Chain Correlators (`MCP-KC01`..`MCP-KC06`)
| Chain ID | Severity | Correlated Planes | Attack Path |
|---|---|---|---|
| `MCP-KC01` | CRITICAL | Pillar I + Pillar II | Poisoned Schema / Rug-Pull Drift (`MCP-001/002/003`) -> Unsandboxed Host Execution (`SBX-001/004/005/008`) |
| `MCP-KC02` | CRITICAL | Pillar I + II + III | Tool Shadowing / Unpinned Pkg (`MCP-004/009/011`) -> Secret Forwarding (`MCP-010/SBX-012`) -> Egress Exfil (`PFW-003/007/SBX-006`) |
| `MCP-KC03` | CRITICAL | Pillar III + Pillar II | Indirect Prompt Injection (`PFW-002/004/009`) -> Tool RCE/Path Traversal (`SBX-008/009/010/013`) -> Open Egress (`SBX-006/PFW-003/007/013`) |
| `MCP-KC04` | CRITICAL | Pillar I + II + III | Unauth/DNS-Rebind Transport (`MCP-005/006`) -> No HITL Destructive Action (`SBX-011/MCP-013/015`) -> Blind Audit (`SBX-015/PFW-013`) |
| `MCP-KC05` | CRITICAL | Pillar I + II + III | SSRF Schema/Wrapper (`MCP-012/008/SBX-014`) -> Open Sandbox Egress (`SBX-006`) -> Cloud Metadata Secret Theft (`PFW-007/MCP-010`) |
| `MCP-KC06` | CRITICAL | Pillar III Multi-Layer | Cross-Tenant Bleed / Obfuscation (`PFW-010/005/006`) -> PII/Canary Leak (`PFW-008/012`) -> Fail-Open Firewall (`PFW-013/015/011`) |
