#!/usr/bin/env python3
"""High-Scale PostgreSQL & API Bot-Defense 18-rule auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("PGED001", "error", "PgBouncerTransactionPoolingEnabled", "Application connections must traverse PgBouncer in transaction pooling mode with bounded server pools."),
    ("PGED002", "error", "PgPoolBackendSaturationCapped", "PgBouncer active backend server pool saturation must stay <= 75% under peak read/write load."),
    ("PGED003", "error", "ReadReplicaReplicationLagCapped", "Read replica replay lag p95 must stay <= 150 ms with automatic read-routing quarantine above threshold."),
    ("PGED004", "error", "StatementAndIdleInTxTimeoutsEnforced", "PostgreSQL must enforce statement_timeout <= 5000 ms and idle_in_transaction_session_timeout <= 10000 ms."),
    ("PGED005", "error", "AutovacuumFreezeAndBloatGuardEnabled", "Per-table autovacuum scale factors and wraparound freeze guards must keep dead-tuple bloat <= 15%."),
    ("PGED006", "error", "ZeroSecretsInPgStatAndEdgeWafLogs", "PostgreSQL pg_stat_activity exports and edge WAF logs must redact Bearer tokens, DSN passwords, and PII."),
    ("PGED007", "error", "EdgeTokenBucketRateLimitingEnabled", "All public API routes must enforce adaptive per-ASN and per-IP token-bucket rate limits at the edge."),
    ("PGED008", "error", "Ja4TlsFingerprintAndManagedChallenge", "Automated headless-browser and credential-stuffing traffic must be challenged via JA4/TLS + Turnstile scoring."),
    ("PGED009", "error", "CacheStampedeSingleflightShieldEnabled", "Hot read endpoints must use singleflight coalescing and stale-while-revalidate to shield PostgreSQL."),
    ("PGED010", "error", "ZeroTrustPgMtlsAndScramSha256Enforced", "PostgreSQL client/replica links must enforce SCRAM-SHA-256 and TLS 1.3 verify-full mTLS."),
    ("PGED011", "error", "HmacDbEdgeAttestationLedgerEnabled", "Pooler, replica failover, and WAF rule mutations must anchor into an immutable HMAC-SHA256 ledger."),
    ("PGED012", "error", "ReplicaFailoverPromotionSecCapped", "Automated HA patroni/replica promotion RTO must remain <= 30 seconds with fencing enabled."),
    ("PGED013", "warning", "WafFalsePositiveRateCapped", "Edge bot-defense false-positive challenge rate on legitimate API clients must stay <= 0.50%."),
    ("PGED014", "warning", "PreparedStatementProtocolCacheEnabled", "PgBouncer max_prepared_statements >= 200 must be enabled to eliminate parse overhead in transaction mode."),
    ("PGED015", "warning", "TablePartitioningAndBrinIndexPruning", "Append-only tables > 50M rows must enforce declarative time partitioning and partition pruning."),
    ("PGED016", "warning", "EdgeBotBlockMitigationEfficiencyFloor", "Edge WAF/CDN shielding must intercept >= 92% of malicious bot requests before hitting origin pods."),
    ("PGED017", "warning", "MandatoryDbEdgeAttributionTags", "Every PostgreSQL cluster, PgBouncer pool, and WAF zone must carry service, owner, cost_center, and env tags."),
    ("PGED018", "warning", "WeeklyBloatAndBotRuleTuningCadence", "Automated index-bloat vacuum audits and WAF bot-threshold tuning sweeps must run <= every 7 days."),
]


def build_hardened_pg_edge_policy() -> dict[str, Any]:
    """Return a compliant 2027 High-Scale PostgreSQL & API Bot-Defense policy manifest."""
    return {
        "cluster_name": "laabe-pg17-edge-prod",
        "pgbouncer_transaction_pooling": True,
        "pg_pool_saturation_pct": 58.0,
        "read_replica_lag_p95_ms": 42.0,
        "statement_timeout_ms": 3000,
        "idle_in_tx_timeout_ms": 5000,
        "table_bloat_pct": 7.5,
        "log_secret_redaction": True,
        "edge_rate_limiting_enabled": True,
        "ja4_bot_challenge_enabled": True,
        "singleflight_cache_shield": True,
        "pg_mtls_scram_sha256": True,
        "hmac_db_edge_ledger_enabled": True,
        "replica_failover_rto_sec": 14,
        "waf_false_positive_pct": 0.12,
        "pgbouncer_max_prepared_statements": 400,
        "partition_pruning_enabled": True,
        "edge_bot_intercept_pct": 96.8,
        "tags": {
            "service": "core-ledger-pg",
            "owner": "db-edge-sre",
            "cost_center": "cc-5200-data",
            "env": "prod",
        },
        "tuning_sweep_days": 4,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "PGED001": lambda p: bool(p.get("pgbouncer_transaction_pooling")),
        "PGED002": lambda p: 0.0 <= float(p.get("pg_pool_saturation_pct", 99.0)) <= 75.0,
        "PGED003": lambda p: 0.0 <= float(p.get("read_replica_lag_p95_ms", 9999.0)) <= 150.0,
        "PGED004": lambda p: (
            100 <= int(p.get("statement_timeout_ms", 99999)) <= 5000
            and 500 <= int(p.get("idle_in_tx_timeout_ms", 99999)) <= 10000
        ),
        "PGED005": lambda p: 0.0 <= float(p.get("table_bloat_pct", 99.0)) <= 15.0,
        "PGED006": lambda p: bool(p.get("log_secret_redaction")),
        "PGED007": lambda p: bool(p.get("edge_rate_limiting_enabled")),
        "PGED008": lambda p: bool(p.get("ja4_bot_challenge_enabled")),
        "PGED009": lambda p: bool(p.get("singleflight_cache_shield")),
        "PGED010": lambda p: bool(p.get("pg_mtls_scram_sha256")),
        "PGED011": lambda p: bool(p.get("hmac_db_edge_ledger_enabled")),
        "PGED012": lambda p: 1 <= int(p.get("replica_failover_rto_sec", 999)) <= 30,
        "PGED013": lambda p: 0.0 <= float(p.get("waf_false_positive_pct", 99.0)) <= 0.5,
        "PGED014": lambda p: int(p.get("pgbouncer_max_prepared_statements", 0)) >= 200,
        "PGED015": lambda p: bool(p.get("partition_pruning_enabled")),
        "PGED016": lambda p: float(p.get("edge_bot_intercept_pct", 0.0)) >= 92.0,
        "PGED017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")
        ),
        "PGED018": lambda p: 1 <= int(p.get("tuning_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_pg_edge_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit High-Scale PostgreSQL & API Bot-Defense manifest against all 18 PGED rules."""
    findings = _check_rules(policy)
    errors = [f for f in findings if f[1] == "error"]
    warnings = [f for f in findings if f[1] == "warning"]
    score = max(0, 100 - len(errors) * 8 - len(warnings) * 3)
    return {
        "passed": len(errors) == 0,
        "score": score,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "failed_rule_ids": [f[0] for f in findings],
        "error_rule_ids": [f[0] for f in errors],
        "findings": [
            {"rule_id": r, "severity": s, "name": n, "message": m}
            for r, s, n, m in findings
        ],
    }


def export_pg_edge_sarif(policy: dict[str, Any], uri: str = "pg-edge-architecture-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_pg_edge_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-pg-bot-defense-auditor",
                        "version": "2.54.0",
                        "rules": [
                            {"id": r, "name": n, "shortDescription": {"text": m}}
                            for r, _, n, m in RULE_CATALOG
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": "error" if f["severity"] == "error" else "warning",
                        "message": {"text": f["message"]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                    }
                    for f in audit["findings"]
                ],
            }
        ],
    }


RULE_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "PGED001": lambda p: p.__setitem__("pgbouncer_transaction_pooling", False),
    "PGED002": lambda p: p.__setitem__("pg_pool_saturation_pct", 96.0),
    "PGED003": lambda p: p.__setitem__("read_replica_lag_p95_ms", 890.0),
    "PGED004": lambda p: p.__setitem__("statement_timeout_ms", 45000),
    "PGED005": lambda p: p.__setitem__("table_bloat_pct", 38.0),
    "PGED006": lambda p: p.__setitem__("log_secret_redaction", False),
    "PGED007": lambda p: p.__setitem__("edge_rate_limiting_enabled", False),
    "PGED008": lambda p: p.__setitem__("ja4_bot_challenge_enabled", False),
    "PGED009": lambda p: p.__setitem__("singleflight_cache_shield", False),
    "PGED010": lambda p: p.__setitem__("pg_mtls_scram_sha256", False),
    "PGED011": lambda p: p.__setitem__("hmac_db_edge_ledger_enabled", False),
    "PGED012": lambda p: p.__setitem__("replica_failover_rto_sec", 120),
    "PGED013": lambda p: p.__setitem__("waf_false_positive_pct", 3.8),
    "PGED014": lambda p: p.__setitem__("pgbouncer_max_prepared_statements", 0),
    "PGED015": lambda p: p.__setitem__("partition_pruning_enabled", False),
    "PGED016": lambda p: p.__setitem__("edge_bot_intercept_pct", 61.0),
    "PGED017": lambda p: p["tags"].pop("cost_center", None),
    "PGED018": lambda p: p.__setitem__("tuning_sweep_days", 28),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened PostgreSQL & API Bot-Defense policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_pg_edge_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
