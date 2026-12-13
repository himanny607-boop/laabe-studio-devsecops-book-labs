# Book 242 — n8n AI Agent Automation Handbook (`code_samples/`)

Zero-dependency **Python 3.11+** verification and reliability engineering lab accompanying ***n8n AI Agent Automation Handbook: Build Self-Hosted Workflows, MCP Routers, and Zero-Code Business Pipelines*** (Laabe Studio).

## Quick Verification (Zero External Packages, Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Modules Included

1. **`n8n_workflow_topology_validator.py`**:
   - Kahn topological sort DAG cycle detector (`N8N-001`..`N8N-012`)
   - Trigger reachability & orphan node detection
   - Production readiness checks: `errorWorkflow`, `executionTimeout`, AI Agent `maxIterations`, HTTP `retryOnFail`, unauthenticated webhooks, and inline secret leak detection
2. **`webhook_hmac_verifier.py`**:
   - Constant-time `HMAC-SHA256` webhook signature verification (`hmac.compare_digest`)
   - Zero-downtime dual-secret rotation support
   - 300-second timestamp skew enforcement, bounded nonce replay cache, and payload size caps
3. **`retry_backoff_mcp_router.py`**:
   - HTTP status code classifier (`429/5xx` retryable vs `400/401/403/404` permanent DLQ)
   - Deterministic jittered exponential backoff honoring `Retry-After` headers
   - Dead-Letter Queue (`DLQRecord`) capture with SHA-256 payload hashing
   - RBAC + Human-in-the-Loop approval + circuit-breaker failover MCP router (`N8nMCPRouter`)
4. **`test_n8n_ai_agent_suite.py`**:
   - 200+ independent unit tests verifying DAG validation, webhook replay defense, backoff/DLQ routing, and MCP policy gates with zero hardcoded secrets.

## Companion Production Kits & Free Online Utilities

- **`LS-147 ($24)`** — *25 Production n8n AI Agent & MCP Router JSON Workflow Vault + Docker Queue-Mode Pack*
- **`tool_330` (Free)** — *n8n Workflow JSON Linter, DAG Cycle Checker & Webhook Security Validator*
