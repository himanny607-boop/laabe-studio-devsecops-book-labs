#!/usr/bin/env python3
"""Multi-Tenant SaaS Isolation & Fair-Queuing 18-rule static auditor + OASIS SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("MTSI001", "error", "PostgresForceRlsEnabled", "Shared multi-tenant PostgreSQL tables must enforce ENABLE and FORCE ROW LEVEL SECURITY."),
    ("MTSI002", "error", "SignedTenantContextPropagation", "Every API, worker, and DB session must extract tenant_id from signed JWT/mTLS claims, never client headers."),
    ("MTSI003", "error", "WeightedFairQueuingLanesEnabled", "Background job workers must enforce Deficit Round-Robin / Weighted Fair Queuing across tenants."),
    ("MTSI004", "error", "ShuffleShardBlastRadiusCapped", "Shuffle-sharded worker cells must cap single-tenant outage blast radius <= 12.5%."),
    ("MTSI005", "error", "PerTenantRateAndConcurrencyCap", "Per-tenant token-bucket rate limits and max concurrent jobs must prevent noisy-neighbor saturation."),
    ("MTSI006", "error", "NoisyNeighborCircuitBreakerSla", "Runaway tenant spikes must trip automated bulkhead quarantine within <= 5 seconds."),
    ("MTSI007", "error", "PerTenantDbStatementTimeoutCapped", "Tenant-scoped SQL queries must enforce statement_timeout <= 5000 ms to prevent lock starvation."),
    ("MTSI008", "error", "StrictTenantCacheAndStoragePrefixing", "Redis keys, S3/R2 prefixes, and vector indexes must enforce mandatory tenant_id namespace isolation."),
    ("MTSI009", "error", "ZeroCrossTenantPiiAndSecretLeakage", "Tenant logs, dead-letter queues, and error responses must redact PII and cross-tenant tokens."),
    ("MTSI010", "error", "TenantEnvelopeKmsEncryptionEnabled", "Enterprise tenant payloads must use per-tenant KMS encryption context keys."),
    ("MTSI011", "error", "HmacTenantIsolationLedgerEnabled", "Tier overrides, shard rebalances, and breaker trips must anchor in an HMAC-SHA256 ledger."),
    ("MTSI012", "error", "DedicatedEnterpriseTierBulkheads", "Enterprise SLA tenants must run on isolated worker pools separate from free/trial tiers."),
    ("MTSI013", "warning", "TenantP99LatencyRatioBounded", "Noisy-neighbor interference must keep victim tenant p99 latency drift <= 1.20x baseline."),
    ("MTSI014", "warning", "PerTenantDlqIsolationEnabled", "Failed async jobs must route to tenant-partitioned dead-letter queues with depth caps."),
    ("MTSI015", "warning", "PerTenantConnectionPoolCap", "No single tenant may consume > 15% of shared database or PgBouncer pool connections."),
    ("MTSI016", "warning", "TenantCogsMicroCentAttribution", "Per-tenant compute, DB, and queue COGS must reconcile in integer micro-cents <= 1.0% variance."),
    ("MTSI017", "warning", "MandatoryMtsiAttributionTags", "Every shard, queue, and tenant pool must carry service, owner, cost_center, and env tags."),
    ("MTSI018", "warning", "WeeklyTenantIsolationChaosSweep", "Automated noisy-neighbor chaos and RLS isolation verification sweeps must run <= every 7 days."),
]


def build_hardened_mtsi_policy() -> dict[str, Any]:
    """Return a compliant 2027 Multi-Tenant SaaS Isolation & Fair-Queuing policy manifest."""
    return {
        "cluster_name": "laabe-saas-isolation-prod",
        "postgres_force_rls": True,
        "signed_tenant_context_only": True,
        "weighted_fair_queuing_enabled": True,
        "max_shard_blast_radius_pct": 6.25,
        "per_tenant_concurrency_cap": 32,
        "breaker_trip_seconds": 3,
        "db_statement_timeout_ms": 3000,
        "strict_cache_storage_prefixing": True,
        "cross_tenant_pii_redaction": True,
        "per_tenant_kms_context": True,
        "hmac_mtsi_ledger_enabled": True,
        "enterprise_tier_bulkheads": True,
        "victim_p99_drift_multiplier": 1.08,
        "per_tenant_dlq_isolated": True,
        "max_tenant_pool_share_pct": 10.0,
        "unattributed_cogs_pct": 0.4,
        "tags": {
            "service": "multi-tenant-control-plane",
            "owner": "saas-reliability-arch",
            "cost_center": "cc-6200-mtsi",
            "env": "production",
        },
        "isolation_chaos_sweep_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "MTSI001": lambda p: bool(p.get("postgres_force_rls")),
        "MTSI002": lambda p: bool(p.get("signed_tenant_context_only")),
        "MTSI003": lambda p: bool(p.get("weighted_fair_queuing_enabled")),
        "MTSI004": lambda p: 0.5 <= float(p.get("max_shard_blast_radius_pct", 100.0)) <= 12.5,
        "MTSI005": lambda p: 1 <= int(p.get("per_tenant_concurrency_cap", 99999)) <= 100,
        "MTSI006": lambda p: 1 <= int(p.get("breaker_trip_seconds", 999)) <= 5,
        "MTSI007": lambda p: 100 <= int(p.get("db_statement_timeout_ms", 999999)) <= 5000,
        "MTSI008": lambda p: bool(p.get("strict_cache_storage_prefixing")),
        "MTSI009": lambda p: bool(p.get("cross_tenant_pii_redaction")),
        "MTSI010": lambda p: bool(p.get("per_tenant_kms_context")),
        "MTSI011": lambda p: bool(p.get("hmac_mtsi_ledger_enabled")),
        "MTSI012": lambda p: bool(p.get("enterprise_tier_bulkheads")),
        "MTSI013": lambda p: 1.0 <= float(p.get("victim_p99_drift_multiplier", 99.0)) <= 1.20,
        "MTSI014": lambda p: bool(p.get("per_tenant_dlq_isolated")),
        "MTSI015": lambda p: 1.0 <= float(p.get("max_tenant_pool_share_pct", 100.0)) <= 15.0,
        "MTSI016": lambda p: 0.0 <= float(p.get("unattributed_cogs_pct", 100.0)) <= 1.0,
        "MTSI017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")
        ),
        "MTSI018": lambda p: 1 <= int(p.get("isolation_chaos_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_mtsi_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Multi-Tenant SaaS Isolation policy manifest against 18 MTSI rules."""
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


def export_mtsi_sarif(policy: dict[str, Any], uri: str = "mtsi-policy.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON payload."""
    audit = audit_mtsi_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-multi-tenant-saas-isolation-auditor",
                        "version": "2.56.0",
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
    "MTSI001": lambda p: p.__setitem__("postgres_force_rls", False),
    "MTSI002": lambda p: p.__setitem__("signed_tenant_context_only", False),
    "MTSI003": lambda p: p.__setitem__("weighted_fair_queuing_enabled", False),
    "MTSI004": lambda p: p.__setitem__("max_shard_blast_radius_pct", 50.0),
    "MTSI005": lambda p: p.__setitem__("per_tenant_concurrency_cap", 5000),
    "MTSI006": lambda p: p.__setitem__("breaker_trip_seconds", 90),
    "MTSI007": lambda p: p.__setitem__("db_statement_timeout_ms", 120000),
    "MTSI008": lambda p: p.__setitem__("strict_cache_storage_prefixing", False),
    "MTSI009": lambda p: p.__setitem__("cross_tenant_pii_redaction", False),
    "MTSI010": lambda p: p.__setitem__("per_tenant_kms_context", False),
    "MTSI011": lambda p: p.__setitem__("hmac_mtsi_ledger_enabled", False),
    "MTSI012": lambda p: p.__setitem__("enterprise_tier_bulkheads", False),
    "MTSI013": lambda p: p.__setitem__("victim_p99_drift_multiplier", 4.8),
    "MTSI014": lambda p: p.__setitem__("per_tenant_dlq_isolated", False),
    "MTSI015": lambda p: p.__setitem__("max_tenant_pool_share_pct", 82.0),
    "MTSI016": lambda p: p.__setitem__("unattributed_cogs_pct", 19.0),
    "MTSI017": lambda p: p["tags"].pop("cost_center", None),
    "MTSI018": lambda p: p.__setitem__("isolation_chaos_sweep_days", 45),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened MTSI policy and inject a single violation."""
    p = deepcopy(build_hardened_mtsi_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
