# Book142 Companion Code Suite — Multi-Cloud IAM Drift & GraphQL Zero-Trust Auditors

> **Zero-Dependency Python 3.11+ Security Engineering Suite**  
> Companion to **Book142**: *Multi-Cloud IAM Drift & GraphQL Zero-Trust Engineering Handbook*  
> Precision companion to **LS-70** (`GraphQLRateGuard Pro`), **LS-71** (`MultiCloudIAMDriftGuard Pro`), and free interactive browser tools **tool_125** & **tool_126** (`https://laabe-studio.pages.dev/tools/`).

## Files in This Suite

| File | Description | Rules Covered |
| :--- | :--- | :--- |
| `multicloud_iam_drift_auditor.py` | Multi-cloud AWS/GCP/Azure IAM policy, trust, SCP, WIF, RBAC, semantic baseline drift diffing, and directed privilege-escalation graph engine with JSON, Markdown & OASIS SARIF 2.1.0 exporters. | `IAM-001` – `IAM-028` (28 rules) |
| `graphql_sdl_ast_auditor.py` | Hand-written zero-dependency GraphQL Lexer + Recursive-Descent AST Parser supporting both SDL schemas and executable Query/Mutation/Subscription documents, complexity/depth/alias/cycle detection, schema `@auth`/`@rateLimit`/`@owner` governance, and cross-document correlation. | `GQL-001` – `GQL-027` (27 rules) |
| `zerotrust_gate_cli.py` | Unified CI/CD policy gate CLI (`audit-iam`, `audit-graphql`, `audit-all`) with `--format json|sarif|markdown`, `--fail-on`, `--baseline` fingerprint suppression, and deterministic `0 / 1 / 2` exit codes. | All 55 rules |
| `test_multicloud_graphql_suite.py` | Comprehensive automated verification suite covering positive/negative rule assertions, Lexer/AST edge cases, BFS escalation graphs, SARIF 2.1.0 schema checks, baseline suppression, and subprocess CLI integration tests. | 104 unit tests |

## Running the Test Suite (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -v
```

## Example CLI Invocations

```bash
# Audit live multi-cloud IAM snapshot against declared IaC baseline state
PYTHONDONTWRITEBYTECODE=1 python3 -B zerotrust_gate_cli.py audit-iam \
  --live live_iam.json \
  --baseline-state baseline_iam.json \
  --format sarif \
  --fail-on high

# Audit GraphQL SDL schema and runtime query document together
PYTHONDONTWRITEBYTECODE=1 python3 -B zerotrust_gate_cli.py audit-graphql \
  --sdl schema.graphql \
  --query operation.graphql \
  --max-depth 6 \
  --max-aliases 10 \
  --max-complexity 250 \
  --format json \
  --fail-on high

# Unified gate across IAM + GraphQL with fingerprint suppression baseline
PYTHONDONTWRITEBYTECODE=1 python3 -B zerotrust_gate_cli.py audit-all \
  --live live_iam.json \
  --sdl schema.graphql \
  --query operation.graphql \
  --baseline accepted_risks.json \
  --format markdown \
  --fail-on critical
```
