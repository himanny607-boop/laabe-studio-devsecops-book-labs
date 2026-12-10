# Book190 Zero-Dependency Auditing Suite (190th Edition Flagship Monograph)

Companion Python 3.11+ standard-library-only security auditing suite for *Kafka, Redis/Valkey & ISO 27001:2022 Security Handbook* (Catalog #190).

## Ecosystem Alignment
- **Pillar 1 (`kafka_security_auditor.py`, 25 rules `KFK-001`..`KFK-025`)**: Aligned with `LS-106` (`ApacheKafkaEventStreamingGuard Pro`) and `tool_221`.
- **Pillar 2 (`redis_valkey_auditor.py`, 25 rules `RDV-001`..`RDV-025`)**: Aligned with `LS-107` (`RedisValkeyCacheSecurityGuard Pro`) and `tool_222`.
- **Pillar 3 (`iso27001_annexa_auditor.py`, 25 rules `ISO-001`..`ISO-025`)**: Aligned with `LS-108` (`ISO27001:2022 AnnexAGuard Pro`) and `tool_223`.
- **Unified Correlator & CLI (`unified_190th_gate_cli.py`)**: 75 rules + 5 cross-pillar compound attack chains (`KRI-X01`..`KRI-X05`), OASIS SARIF 2.1.0 output, PR Markdown summary, and deterministic exit codes (`0` PASS / `2` FAIL).

## Quick Verification Commands (Zero Bytecode)
```bash
# Run hardened 100/100 baseline check (PR Markdown, exit 0)
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_190th_gate_cli.py --baseline --format markdown

# Run vulnerable 75-rule stress check (OASIS SARIF 2.1.0, exit 2)
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_190th_gate_cli.py --vulnerable --format sarif

# Execute complete zero-dependency unit test suite (175+ tests, PYC_COUNT = 0)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_kafka_redis_iso27001_suite.py
```
