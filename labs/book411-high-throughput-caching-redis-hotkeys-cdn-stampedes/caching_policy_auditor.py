#!/usr/bin/env python3
"""High-Throughput Caching Engineering 18-rule static auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("CACH001", "error", "SingleflightRequestCoalescing", "Origin/cache-miss paths must enable singleflight request coalescing against thundering herds."),
    ("CACH002", "error", "JitteredTtlDistribution", "Cache TTLs must apply >= 15% randomized jitter to prevent synchronized mass expiration."),
    ("CACH003", "error", "StaleWhileRevalidateWindow", "Hot endpoints must serve stale-while-revalidate windows during background refresh."),
    ("CACH004", "error", "HotKeyLocalL1Replication", "Keys exceeding 5,000 QPS must replicate via bounded in-process L1 cache or key-sharding."),
    ("CACH005", "error", "RedisEvictionPolicyLfu", "Redis/Valkey cache tiers must enforce allkeys-lfu or volatile-lfu eviction instead of noeviction."),
    ("CACH006", "error", "CachePenetrationBloomOrNull", "Negative/non-existent lookups must be shielded by Bloom filter or short-TTL null caching."),
    ("CACH007", "error", "CdnOriginShieldEnabled", "Multi-POP CDN tiers must route cache misses through a regional Origin Shield."),
    ("CACH008", "error", "RedisTlsAndAclLeastPrivilege", "Production Redis/Valkey clusters must enforce TLS 1.3 and scoped ACL users without default all-commands."),
    ("CACH009", "error", "BigKeyPayloadCeiling", "Cached Redis values must remain <= 128 KB to avoid single-threaded event-loop stalls."),
    ("CACH010", "error", "CircuitBreakerOriginFallback", "Cache miss storm paths must enforce circuit-breaker concurrency caps toward origin databases."),
    ("CACH011", "error", "ZeroBlockingKeysCommands", "Production ACLs must disable O(N) blocking commands (KEYS, FLUSHALL, FLUSHDB, MONITOR)."),
    ("CACH012", "error", "BoundedClientConnPoolTimeout", "Cache clients must configure bounded pool size and <= 50ms socket/connect timeouts."),
    ("CACH013", "warning", "SurrogateKeyInstantPurge", "CDN invalidation must use tagged Surrogate-Key purges instead of global wildcard flushes."),
    ("CACH014", "warning", "ClusterSlotSkewThreshold", "Redis Cluster shard key-slot QPS skew must stay <= 2.0x median shard load."),
    ("CACH015", "warning", "CompressionThresholdApplied", "Cache payloads > 4 KB should use zstd/lz4 compression before network serialization."),
    ("CACH016", "warning", "MemoryFragmentationCeiling", "Redis mem_fragmentation_ratio must remain between 1.00 and 1.50."),
    ("CACH017", "warning", "MandatoryFinOpsCacheTags", "Every cache cluster and CDN distribution must carry service, owner, cost_center, and env tags."),
    ("CACH018", "warning", "WeeklyHotKeyTelemetryAudit", "Top-K hot-key and stampede hit-ratio audits must run at least every 7 days."),
]


def build_hardened_caching_policy() -> dict[str, Any]:
    """Return a compliant 2027 High-Throughput Caching manifest."""
    return {
        "cluster_name": "edge-feed-valkey-prod",
        "singleflight_coalescing_enabled": True,
        "ttl_jitter_pct": 20.0,
        "stale_while_revalidate_sec": 45,
        "hotkey_l1_replication_enabled": True,
        "eviction_policy": "allkeys-lfu",
        "penetration_guard_mode": "bloom_plus_null_cache",
        "cdn_origin_shield_enabled": True,
        "tls_and_scoped_acl_enabled": True,
        "max_value_payload_kb": 64,
        "origin_concurrency_circuit_breaker": True,
        "blocking_commands_disabled": True,
        "client_timeout_ms": 25,
        "surrogate_key_purge_enabled": True,
        "cluster_slot_skew_ratio": 1.25,
        "payload_compression_enabled": True,
        "mem_fragmentation_ratio": 1.18,
        "tags": {
            "service": "feed-cache",
            "owner": "edge-platform",
            "cost_center": "cc-4110",
            "env": "prod",
        },
        "hotkey_audit_interval_days": 7,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "CACH001": lambda p: bool(p.get("singleflight_coalescing_enabled")),
        "CACH002": lambda p: float(p.get("ttl_jitter_pct", 0.0)) >= 15.0,
        "CACH003": lambda p: int(p.get("stale_while_revalidate_sec", 0)) >= 15,
        "CACH004": lambda p: bool(p.get("hotkey_l1_replication_enabled")),
        "CACH005": lambda p: p.get("eviction_policy") in ("allkeys-lfu", "volatile-lfu"),
        "CACH006": lambda p: p.get("penetration_guard_mode") in ("bloom_plus_null_cache", "bloom_filter"),
        "CACH007": lambda p: bool(p.get("cdn_origin_shield_enabled")),
        "CACH008": lambda p: bool(p.get("tls_and_scoped_acl_enabled")),
        "CACH009": lambda p: 1 <= int(p.get("max_value_payload_kb", 9999)) <= 128,
        "CACH010": lambda p: bool(p.get("origin_concurrency_circuit_breaker")),
        "CACH011": lambda p: bool(p.get("blocking_commands_disabled")),
        "CACH012": lambda p: 1 <= int(p.get("client_timeout_ms", 9999)) <= 50,
        "CACH013": lambda p: bool(p.get("surrogate_key_purge_enabled")),
        "CACH014": lambda p: float(p.get("cluster_slot_skew_ratio", 99.0)) <= 2.0,
        "CACH015": lambda p: bool(p.get("payload_compression_enabled")),
        "CACH016": lambda p: 1.0 <= float(p.get("mem_fragmentation_ratio", 9.9)) <= 1.50,
        "CACH017": lambda p: all(bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")),
        "CACH018": lambda p: 1 <= int(p.get("hotkey_audit_interval_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_caching_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit caching manifest against all 18 CACH rules and return deterministic score."""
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


def export_caching_sarif(policy: dict[str, Any], uri: str = "caching-architecture-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_caching_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-high-throughput-caching-auditor",
                        "version": "2.48.0",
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
    "CACH001": lambda p: p.__setitem__("singleflight_coalescing_enabled", False),
    "CACH002": lambda p: p.__setitem__("ttl_jitter_pct", 0.0),
    "CACH003": lambda p: p.__setitem__("stale_while_revalidate_sec", 0),
    "CACH004": lambda p: p.__setitem__("hotkey_l1_replication_enabled", False),
    "CACH005": lambda p: p.__setitem__("eviction_policy", "noeviction"),
    "CACH006": lambda p: p.__setitem__("penetration_guard_mode", "none"),
    "CACH007": lambda p: p.__setitem__("cdn_origin_shield_enabled", False),
    "CACH008": lambda p: p.__setitem__("tls_and_scoped_acl_enabled", False),
    "CACH009": lambda p: p.__setitem__("max_value_payload_kb", 2048),
    "CACH010": lambda p: p.__setitem__("origin_concurrency_circuit_breaker", False),
    "CACH011": lambda p: p.__setitem__("blocking_commands_disabled", False),
    "CACH012": lambda p: p.__setitem__("client_timeout_ms", 1500),
    "CACH013": lambda p: p.__setitem__("surrogate_key_purge_enabled", False),
    "CACH014": lambda p: p.__setitem__("cluster_slot_skew_ratio", 6.4),
    "CACH015": lambda p: p.__setitem__("payload_compression_enabled", False),
    "CACH016": lambda p: p.__setitem__("mem_fragmentation_ratio", 2.85),
    "CACH017": lambda p: p["tags"].pop("cost_center", None),
    "CACH018": lambda p: p.__setitem__("hotkey_audit_interval_days", 45),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened caching policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_caching_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
