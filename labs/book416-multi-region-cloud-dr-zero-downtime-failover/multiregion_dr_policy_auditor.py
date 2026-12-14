#!/usr/bin/env python3
"""Multi-Region Cloud Disaster Recovery & Zero-Downtime Failover 18-rule static auditor + SARIF 2.1.0."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("MCDR001", "error", "Tier0RpoBudgetCeiling", "Tier-0 stateful services must sustain cross-region replication RPO <= 5 seconds."),
    ("MCDR002", "error", "Tier0RtoFailoverCeiling", "End-to-end automated regional failover RTO must complete within <= 60 seconds."),
    ("MCDR003", "error", "MonotonicSplitBrainFencing", "Database promotion must enforce strictly monotonic fencing epochs to block split-brain writes."),
    ("MCDR004", "error", "LowTtlHealthCheckedDns", "Global traffic routing must pair multi-vantage health checks with DNS TTL <= 30 seconds."),
    ("MCDR005", "error", "ControlPlaneRegionIndependence", "Failover execution must not depend on control-plane APIs hosted inside the impaired primary region."),
    ("MCDR006", "error", "WarmStandbyCapacityFloor", "Standby region must keep >= 75% of Tier-0 peak compute and connection pool capacity pre-warmed."),
    ("MCDR007", "error", "IndependentRegionalKmsKeys", "Encrypted replicas and backups must use independent regional KMS CMKs without cross-region unwrap failure."),
    ("MCDR008", "error", "ImmutableWormPitrBackups", "Cross-region PITR WAL archives must be stored in immutable Object-Lock WORM vaults."),
    ("MCDR009", "error", "GracefulConnectionDrainCap", "Regional traffic eviction must gracefully drain in-flight requests within <= 30s before hard cutoff."),
    ("MCDR010", "error", "ZeroCircularCrossRegionDeps", "Regional service graphs must eliminate circular cross-region RPC calls on Tier-0 request paths."),
    ("MCDR011", "error", "SealedRegionalBreakGlassAuth", "Automated failover orchestrators must use short-lived OIDC/workload identities without static IAM keys."),
    ("MCDR012", "error", "AutomatedCanaryGamedayGate", "Live automated regional failover gameday drills must execute at least every 30 days."),
    ("MCDR013", "warning", "QuorumWitnessTieBreaker", "Two-region active topologies must deploy an external third-region or cloud witness quorum arbiter."),
    ("MCDR014", "warning", "ShadowCachePrewarmingEnabled", "Standby Redis/CDN tiers should receive shadow traffic or periodic warming ahead of cutover."),
    ("MCDR015", "warning", "BlastRadiusBulkheadIsolation", "Regional failure domains must isolate blast radius with per-region rate limits and circuit breakers."),
    ("MCDR016", "warning", "PitrSnapshotFreshnessWindow", "Verified cross-region PITR snapshot age must stay <= 24 hours."),
    ("MCDR017", "warning", "MandatoryDrFinOpsTags", "Every multi-region DR resource must carry service, owner, cost_center, and env attribution tags."),
    ("MCDR018", "warning", "WeeklyReplicationLagAudit", "Replication lag p99, witness health, and egress drift audits must run at least every 7 days."),
]


def build_hardened_multiregion_dr_policy() -> dict[str, Any]:
    """Return a compliant 2027 Multi-Region Cloud DR & Failover manifest."""
    return {
        "topology_name": "global-tier0-active-hotstandby",
        "rpo_seconds": 2.5,
        "rto_seconds": 38.0,
        "monotonic_fencing_enabled": True,
        "dns_ttl_seconds": 15,
        "control_plane_region_independent": True,
        "warm_standby_capacity_pct": 85.0,
        "independent_regional_kms_enabled": True,
        "immutable_worm_pitr_enabled": True,
        "connection_drain_seconds": 20,
        "zero_circular_cross_region_deps": True,
        "workload_oidc_auth_enabled": True,
        "gameday_drill_interval_days": 14,
        "third_region_witness_enabled": True,
        "shadow_cache_prewarming_enabled": True,
        "regional_bulkhead_isolation_enabled": True,
        "pitr_snapshot_max_age_hours": 6,
        "tags": {
            "service": "checkout-core-dr",
            "owner": "platform-sre",
            "cost_center": "cc-4160",
            "env": "prod",
        },
        "lag_audit_interval_days": 7,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "MCDR001": lambda p: 0.0 < float(p.get("rpo_seconds", 999.0)) <= 5.0,
        "MCDR002": lambda p: 0.0 < float(p.get("rto_seconds", 999.0)) <= 60.0,
        "MCDR003": lambda p: bool(p.get("monotonic_fencing_enabled")),
        "MCDR004": lambda p: 1 <= int(p.get("dns_ttl_seconds", 9999)) <= 30,
        "MCDR005": lambda p: bool(p.get("control_plane_region_independent")),
        "MCDR006": lambda p: float(p.get("warm_standby_capacity_pct", 0.0)) >= 75.0,
        "MCDR007": lambda p: bool(p.get("independent_regional_kms_enabled")),
        "MCDR008": lambda p: bool(p.get("immutable_worm_pitr_enabled")),
        "MCDR009": lambda p: 1 <= int(p.get("connection_drain_seconds", 999)) <= 30,
        "MCDR010": lambda p: bool(p.get("zero_circular_cross_region_deps")),
        "MCDR011": lambda p: bool(p.get("workload_oidc_auth_enabled")),
        "MCDR012": lambda p: 1 <= int(p.get("gameday_drill_interval_days", 999)) <= 30,
        "MCDR013": lambda p: bool(p.get("third_region_witness_enabled")),
        "MCDR014": lambda p: bool(p.get("shadow_cache_prewarming_enabled")),
        "MCDR015": lambda p: bool(p.get("regional_bulkhead_isolation_enabled")),
        "MCDR016": lambda p: 1 <= int(p.get("pitr_snapshot_max_age_hours", 999)) <= 24,
        "MCDR017": lambda p: all(bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")),
        "MCDR018": lambda p: 1 <= int(p.get("lag_audit_interval_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_multiregion_dr_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit multi-region DR manifest against all 18 MCDR rules."""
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


def export_multiregion_dr_sarif(policy: dict[str, Any], uri: str = "multiregion-dr-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_multiregion_dr_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-multiregion-dr-auditor",
                        "version": "2.49.0",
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
    "MCDR001": lambda p: p.__setitem__("rpo_seconds", 45.0),
    "MCDR002": lambda p: p.__setitem__("rto_seconds", 480.0),
    "MCDR003": lambda p: p.__setitem__("monotonic_fencing_enabled", False),
    "MCDR004": lambda p: p.__setitem__("dns_ttl_seconds", 300),
    "MCDR005": lambda p: p.__setitem__("control_plane_region_independent", False),
    "MCDR006": lambda p: p.__setitem__("warm_standby_capacity_pct", 20.0),
    "MCDR007": lambda p: p.__setitem__("independent_regional_kms_enabled", False),
    "MCDR008": lambda p: p.__setitem__("immutable_worm_pitr_enabled", False),
    "MCDR009": lambda p: p.__setitem__("connection_drain_seconds", 180),
    "MCDR010": lambda p: p.__setitem__("zero_circular_cross_region_deps", False),
    "MCDR011": lambda p: p.__setitem__("workload_oidc_auth_enabled", False),
    "MCDR012": lambda p: p.__setitem__("gameday_drill_interval_days", 180),
    "MCDR013": lambda p: p.__setitem__("third_region_witness_enabled", False),
    "MCDR014": lambda p: p.__setitem__("shadow_cache_prewarming_enabled", False),
    "MCDR015": lambda p: p.__setitem__("regional_bulkhead_isolation_enabled", False),
    "MCDR016": lambda p: p.__setitem__("pitr_snapshot_max_age_hours", 120),
    "MCDR017": lambda p: p["tags"].pop("cost_center", None),
    "MCDR018": lambda p: p.__setitem__("lag_audit_interval_days", 45),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened multi-region DR policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_multiregion_dr_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
