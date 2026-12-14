#!/usr/bin/env python3
"""Cloud Network FinOps & CI/CD Speed Engineering 18-rule auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("NCFN001", "error", "VpcGatewayEndpointsEnabled", "VPC Gateway and PrivateLink endpoints must be enabled for S3, DynamoDB, ECR, and artifact registries."),
    ("NCFN002", "error", "NatGatewayEgressShareCapped", "NAT Gateway traffic share must remain <= 15% of total outbound VPC bytes."),
    ("NCFN003", "error", "CrossAzReplicationTrafficCapped", "Cross-AZ data transfer must stay <= 12% of total cluster traffic via topology-aware routing."),
    ("NCFN004", "error", "CdnOriginShieldAndCacheFloor", "Edge static and API workloads must enable CDN Origin Shield with >= 85% cache-hit ratio."),
    ("NCFN005", "error", "InVpcContainerRegistryMirror", "Kubernetes nodes and CI runners must pull container layers through an in-VPC pull-through registry mirror."),
    ("NCFN006", "error", "EphemeralCiRunnerAutoScaleToZero", "Self-hosted CI runners must auto-terminate idle capacity within <= 5 minutes."),
    ("NCFN007", "error", "CiRemoteBuildCacheAndDeduplication", "CI pipelines must enforce content-addressed remote build caching with >= 70% hit ratio."),
    ("NCFN008", "error", "SelectivePathTriggerAndConcurrencyCancel", "Pull-request workflows must cancel superseded in-flight runs and enforce path filters."),
    ("NCFN009", "error", "ZeroSecretsInNetFlowAndRunnerLogs", "VPC Flow Logs, CDN exports, and CI runner logs must redact tokens, API keys, and PII."),
    ("NCFN010", "error", "ZstdPayloadAndArtifactCompression", "Cross-region replication, CI artifacts, and API payloads > 4KB must enable zstd/brotli compression."),
    ("NCFN011", "error", "HmacFinOpsAttestationLedgerEnabled", "Egress and CI runner chargeback postings must anchor into an immutable HMAC-SHA256 ledger."),
    ("NCFN012", "error", "RunnerJobTimeoutAndArtifactRetentionCap", "CI job timeouts must be capped at <= 25 minutes with transient artifacts expiring <= 14 days."),
    ("NCFN013", "warning", "SpotAndArm64CiRunnerMixFloor", "CI runner fleets must run >= 65% capacity on Spot/Preemptible and ARM64 Graviton instances."),
    ("NCFN014", "warning", "Ipv6EgressOnlyAndDirectPeering", "Outbound IPv6 traffic must route via Egress-Only IGW or Direct VPC Peering."),
    ("NCFN015", "warning", "BuildMinuteP95DurationTarget", "Pull-request CI build and test p95 duration must remain <= 8.0 minutes."),
    ("NCFN016", "warning", "CiFlakyTestQuarantineRateCap", "Flaky test retry waste must remain <= 2.0% of monthly CI runner minutes."),
    ("NCFN017", "warning", "MandatoryNetCiFinOpsTags", "Every NAT Gateway, CDN distribution, and runner pool must carry service, owner, cost_center, and env tags."),
    ("NCFN018", "warning", "WeeklyEgressAndRunnerRightsizingCadence", "Automated network egress and CI runner SKU right-sizing sweeps must run <= every 7 days."),
]


def build_hardened_net_cicd_policy() -> dict[str, Any]:
    """Return a compliant 2027 Cloud Network FinOps + CI/CD Speed policy manifest."""
    return {
        "platform_name": "laabe-net-cicd-finops-prod",
        "vpc_gateway_endpoints_enabled": True,
        "nat_gateway_egress_share_pct": 8.5,
        "cross_az_traffic_share_pct": 7.0,
        "cdn_origin_shield_cache_hit_pct": 91.0,
        "in_vpc_registry_mirror_enabled": True,
        "ephemeral_runner_idle_minutes": 3,
        "remote_build_cache_hit_pct": 82.0,
        "concurrency_cancel_in_progress": True,
        "flow_and_runner_log_secret_redaction": True,
        "zstd_compression_enabled": True,
        "hmac_finops_ledger_enabled": True,
        "ci_job_timeout_minutes": 18,
        "ci_artifact_retention_days": 7,
        "spot_arm64_runner_share_pct": 78.0,
        "ipv6_egress_only_peering_enabled": True,
        "ci_p95_duration_minutes": 5.8,
        "flaky_retry_waste_pct": 0.9,
        "tags": {
            "service": "core-platform-ci",
            "owner": "platform-finops",
            "cost_center": "cc-3400-infra",
            "env": "prod",
        },
        "rightsizing_sweep_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "NCFN001": lambda p: bool(p.get("vpc_gateway_endpoints_enabled")),
        "NCFN002": lambda p: 0.0 <= float(p.get("nat_gateway_egress_share_pct", 99.0)) <= 15.0,
        "NCFN003": lambda p: 0.0 <= float(p.get("cross_az_traffic_share_pct", 99.0)) <= 12.0,
        "NCFN004": lambda p: float(p.get("cdn_origin_shield_cache_hit_pct", 0.0)) >= 85.0,
        "NCFN005": lambda p: bool(p.get("in_vpc_registry_mirror_enabled")),
        "NCFN006": lambda p: 1 <= int(p.get("ephemeral_runner_idle_minutes", 99)) <= 5,
        "NCFN007": lambda p: float(p.get("remote_build_cache_hit_pct", 0.0)) >= 70.0,
        "NCFN008": lambda p: bool(p.get("concurrency_cancel_in_progress")),
        "NCFN009": lambda p: bool(p.get("flow_and_runner_log_secret_redaction")),
        "NCFN010": lambda p: bool(p.get("zstd_compression_enabled")),
        "NCFN011": lambda p: bool(p.get("hmac_finops_ledger_enabled")),
        "NCFN012": lambda p: (
            1 <= int(p.get("ci_job_timeout_minutes", 999)) <= 25
            and 1 <= int(p.get("ci_artifact_retention_days", 999)) <= 14
        ),
        "NCFN013": lambda p: float(p.get("spot_arm64_runner_share_pct", 0.0)) >= 65.0,
        "NCFN014": lambda p: bool(p.get("ipv6_egress_only_peering_enabled")),
        "NCFN015": lambda p: 0.1 <= float(p.get("ci_p95_duration_minutes", 99.0)) <= 8.0,
        "NCFN016": lambda p: 0.0 <= float(p.get("flaky_retry_waste_pct", 99.0)) <= 2.0,
        "NCFN017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")
        ),
        "NCFN018": lambda p: 1 <= int(p.get("rightsizing_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_net_cicd_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Cloud Network FinOps & CI/CD Speed manifest against all 18 NCFN rules."""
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


def export_net_cicd_sarif(policy: dict[str, Any], uri: str = "net-cicd-finops-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_net_cicd_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-net-cicd-finops-auditor",
                        "version": "2.53.0",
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
    "NCFN001": lambda p: p.__setitem__("vpc_gateway_endpoints_enabled", False),
    "NCFN002": lambda p: p.__setitem__("nat_gateway_egress_share_pct", 46.0),
    "NCFN003": lambda p: p.__setitem__("cross_az_traffic_share_pct", 34.0),
    "NCFN004": lambda p: p.__setitem__("cdn_origin_shield_cache_hit_pct", 52.0),
    "NCFN005": lambda p: p.__setitem__("in_vpc_registry_mirror_enabled", False),
    "NCFN006": lambda p: p.__setitem__("ephemeral_runner_idle_minutes", 45),
    "NCFN007": lambda p: p.__setitem__("remote_build_cache_hit_pct", 18.0),
    "NCFN008": lambda p: p.__setitem__("concurrency_cancel_in_progress", False),
    "NCFN009": lambda p: p.__setitem__("flow_and_runner_log_secret_redaction", False),
    "NCFN010": lambda p: p.__setitem__("zstd_compression_enabled", False),
    "NCFN011": lambda p: p.__setitem__("hmac_finops_ledger_enabled", False),
    "NCFN012": lambda p: p.__setitem__("ci_job_timeout_minutes", 120),
    "NCFN013": lambda p: p.__setitem__("spot_arm64_runner_share_pct", 15.0),
    "NCFN014": lambda p: p.__setitem__("ipv6_egress_only_peering_enabled", False),
    "NCFN015": lambda p: p.__setitem__("ci_p95_duration_minutes", 24.5),
    "NCFN016": lambda p: p.__setitem__("flaky_retry_waste_pct", 9.8),
    "NCFN017": lambda p: p["tags"].pop("cost_center", None),
    "NCFN018": lambda p: p.__setitem__("rightsizing_sweep_days", 30),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened Cloud Network & CI/CD FinOps policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_net_cicd_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
