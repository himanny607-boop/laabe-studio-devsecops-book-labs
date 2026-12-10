# CloudTrail SIEM & Detection-as-Code Engineering Suite (`Book153`)

Zero-dependency Python 3.11+ AWS CloudTrail normalization, SHA-256 digest chain verification, Sigma-style detection engine (24 built-in rules), cross-account `sts:AssumeRole` timeline reconstructor, and OASIS SARIF 2.1.0 CI/CD gate CLI.

## Companion Integration (`LS-79` & `tool_149`)
- **LS-79 (CloudTrail Detection & Forensic Rule Pack):** Mirrors the 24 declarative JSON rule schemas, suppression registry structure, and replay fixture contracts shipped in the LS-79 companion bundle.
- **tool_149 (Multi-Account CloudTrail SIEM Gate & Timeline Runner):** Uses the exact `cloudtrail_siem_cli.py` subcommand contract (`scan`, `timeline`, `verify-digest`, `sarif`, `validate-rules`) and deterministic exit codes (`0` pass, `2` policy block, `1` runtime error) for CI/CD integration.

## Modules
- `cloudtrail_normalizer.py`: Parses AWS CloudTrail JSON (`{"Records": [...]}`), JSONL, and `.json.gz`; normalizes timestamps, principal types, MFA state, IP classes, and User-Agent fingerprints; verifies AWS CloudTrail SHA-256 digest chains (`verify_digest_chain`).
- `detection_rule_engine.py`: Sigma-compatible rule evaluation engine with dotted paths, 14 operators (`eq`, `ne`, `contains`, `startswith`, `endswith`, `regex`, `in`, `not_in`, `cidr`, `exists`, `gt`, `gte`, `lt`, `lte`), safe boolean parser, sliding-window thresholds, suppression governance, dynamic scoring, and 24 built-in AWS rules.
- `timeline_reconstructor.py`: Tracks cross-account `sts:AssumeRole` and `sts:GetFederationToken` pivot chains via ARNs and issued temporary `accessKeyId` tokens; classifies Kill-Chain phases; computes Blast Radius and 0–100 risk score; exports JSON and Markdown briefings.
- `cloudtrail_siem_cli.py`: Unified zero-dependency CLI with OASIS SARIF 2.1.0 generation and `--fail-on` CI gates.
- `test_cloudtrail_siem_suite.py`: Comprehensive `unittest` suite (108+ tests).

## Quick Start (Zero Dependencies, Python 3.11+)
```bash
# Validate all 24 built-in detection rules
PYTHONDONTWRITEBYTECODE=1 python3 -B cloudtrail_siem_cli.py validate-rules

# Scan CloudTrail logs (JSON, JSONL, .json.gz, or directory) with a CI gate
PYTHONDONTWRITEBYTECODE=1 python3 -B cloudtrail_siem_cli.py scan ./logs/ --fail-on high

# Generate a Markdown multi-account incident timeline
PYTHONDONTWRITEBYTECODE=1 python3 -B cloudtrail_siem_cli.py timeline ./logs/ --format markdown -o briefing.md

# Export OASIS SARIF 2.1.0 for GitHub Code Scanning / CI pipelines
PYTHONDONTWRITEBYTECODE=1 python3 -B cloudtrail_siem_cli.py sarif ./logs/ -o results.sarif --fail-on critical

# Verify CloudTrail SHA-256 digest chain integrity
PYTHONDONTWRITEBYTECODE=1 python3 -B cloudtrail_siem_cli.py verify-digest ./digests/ --log-dir ./logs/
```

## Running the Unit Test Suite
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
