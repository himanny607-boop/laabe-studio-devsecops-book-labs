#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 391 Companion Lab (Lab #148): Cloud Network Egress & NAT Gateway FinOps Policy Auditor
18 deterministic rules (EGRESS001..EGRESS018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_egress_nat_policy() -> Dict[str, Any]:
    """Return a baseline 2027 production Cloud Egress & NAT FinOps policy passing all 18 rules."""
    return {
        "vpc_and_nat_offload": {
            "vpc_gateway_endpoints_s3_ddb": True,
            "privatelink_high_volume_apis_enabled": True,
            "nat_gateway_traffic_share_pct": 9.5,
            "ipv6_egress_only_igw_enabled": True,
            "internal_subnet_public_egress_blocked": True,
            "registry_pull_through_cache_enabled": True,
        },
        "cross_az_and_cdn": {
            "az_local_traffic_affinity_pct": 91.0,
            "cdn_origin_shield_enabled": True,
            "cdn_cache_hit_ratio_pct": 92.5,
            "payload_compression_enabled": True,
            "cross_region_replication_share_pct": 6.0,
            "cross_az_fanout_compression_enabled": True,
        },
        "governance_and_budget": {
            "egress_flow_logs_enabled": True,
            "nat_monthly_budget_pct_cap": 8.0,
            "direct_vpc_peering_high_volume": True,
            "mandatory_egress_cost_tags": True,
            "egress_daily_anomaly_threshold_pct": 15.0,
            "egress_weekly_showback_enabled": True,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("EGRESS001", "error", "Deploy zero-cost VPC Gateway Endpoints for S3 and DynamoDB traffic",
     lambda p: _get(p, "vpc_and_nat_offload", "vpc_gateway_endpoints_s3_ddb") is True,
     "Enable S3 and DynamoDB VPC Gateway Endpoints to bypass NAT Gateway $0.045/GB processing."),
    ("EGRESS002", "error", "Route high-volume cloud APIs via VPC Interface Endpoints / PrivateLink",
     lambda p: _get(p, "vpc_and_nat_offload", "privatelink_high_volume_apis_enabled") is True,
     "Replace NAT-routed ECR, STS, KMS, and Secrets Manager calls with PrivateLink endpoints."),
    ("EGRESS003", "error", "Cap NAT Gateway processed traffic share <= 15% of total cloud egress",
     lambda p: isinstance(_get(p, "vpc_and_nat_offload", "nat_gateway_traffic_share_pct"), (int, float)) and 0.0 <= _get(p, "vpc_and_nat_offload", "nat_gateway_traffic_share_pct") <= 15.0,
     "Offload object store, registry, and telemetry payloads off NAT Gateways to keep share <= 15%."),
    ("EGRESS004", "warning", "Enable IPv6 Egress-Only Internet Gateway for public IPv6 outbound calls",
     lambda p: _get(p, "vpc_and_nat_offload", "ipv6_egress_only_igw_enabled") is True,
     "Route dual-stack outbound IPv6 traffic through free Egress-Only IGWs instead of NAT44."),
    ("EGRESS005", "error", "Block unrestricted public internet NAT egress from internal DB and ML subnets",
     lambda p: _get(p, "vpc_and_nat_offload", "internal_subnet_public_egress_blocked") is True,
     "Enforce private-only security groups and NACL egress blocks on data and training tiers."),
    ("EGRESS006", "error", "Enable in-VPC container registry pull-through cache to stop repeat image pulls",
     lambda p: _get(p, "vpc_and_nat_offload", "registry_pull_through_cache_enabled") is True,
     "Cache Docker Hub, GHCR, and upstream base layers in-region via pull-through cache."),
    ("EGRESS007", "error", "Enforce >= 85% AZ-local traffic affinity for chatty microservices, Kafka & Redis",
     lambda p: isinstance(_get(p, "cross_az_and_cdn", "az_local_traffic_affinity_pct"), (int, float)) and 85.0 <= _get(p, "cross_az_and_cdn", "az_local_traffic_affinity_pct") <= 100.0,
     "Use Topology Aware Routing, Kafka rack-awareness, and read-local replicas (>= 85%)."),
    ("EGRESS008", "error", "Enable CDN Edge + Origin Shield to cut origin internet egress >= 70%",
     lambda p: _get(p, "cross_az_and_cdn", "cdn_origin_shield_enabled") is True,
     "Front public assets and cacheable APIs with Cloudflare/CloudFront Origin Shield."),
    ("EGRESS009", "warning", "Maintain CDN edge cache hit ratio >= 85% across static and API routes",
     lambda p: isinstance(_get(p, "cross_az_and_cdn", "cdn_cache_hit_ratio_pct"), (int, float)) and 85.0 <= _get(p, "cross_az_and_cdn", "cdn_cache_hit_ratio_pct") <= 100.0,
     "Normalize query-string cache keys and raise TTLs so CDN cache hit ratio stays >= 85%."),
    ("EGRESS010", "error", "Enable zstd/brotli/gzip payload compression on cross-AZ RPCs and egress APIs",
     lambda p: _get(p, "cross_az_and_cdn", "payload_compression_enabled") is True,
     "Compress gRPC, Kafka, OTLP telemetry, and JSON responses prior to network serialization."),
    ("EGRESS011", "warning", "Cap cross-region replication share <= 10% of aggregate cloud transfer volume",
     lambda p: isinstance(_get(p, "cross_az_and_cdn", "cross_region_replication_share_pct"), (int, float)) and 0.0 <= _get(p, "cross_az_and_cdn", "cross_region_replication_share_pct") <= 10.0,
     "Filter non-critical logs and ephemeral backups out of cross-region replication pipelines."),
    ("EGRESS012", "error", "Enforce cross-AZ replication fanout compression for streaming brokers",
     lambda p: _get(p, "cross_az_and_cdn", "cross_az_fanout_compression_enabled") is True,
     "Require zstd/lz4 broker compression before cross-AZ partition replication."),
    ("EGRESS013", "warning", "Enable VPC Flow Logs / NetFlow sampling for per-workload egress attribution",
     lambda p: _get(p, "governance_and_budget", "egress_flow_logs_enabled") is True,
     "Attribute top cross-AZ and NAT talkers accurately using sampled Flow Logs."),
    ("EGRESS014", "error", "Cap NAT Gateway spend <= 12% of total cloud infrastructure monthly budget",
     lambda p: isinstance(_get(p, "governance_and_budget", "nat_monthly_budget_pct_cap"), (int, float)) and 0.0 < _get(p, "governance_and_budget", "nat_monthly_budget_pct_cap") <= 12.0,
     "Fail budget gates when NAT processing + egress exceeds 12% of cloud compute spend."),
    ("EGRESS015", "warning", "Bypass Transit Gateway per-GB hops via direct VPC peering for high-volume pairs",
     lambda p: _get(p, "governance_and_budget", "direct_vpc_peering_high_volume") is True,
     "Use direct VPC peering instead of TGW ($0.02/GB) for top intra-region data flows."),
    ("EGRESS016", "error", "Require owner, env, and cost_center tags on every NAT Gateway, TGW, and ALB",
     lambda p: _get(p, "governance_and_budget", "mandatory_egress_cost_tags") is True,
     "Block untagged networking infrastructure deployments in CI/CD admission checks."),
    ("EGRESS017", "warning", "Trigger automated daily egress GB anomaly alerts within <= 20% spike",
     lambda p: isinstance(_get(p, "governance_and_budget", "egress_daily_anomaly_threshold_pct"), (int, float)) and 1.0 <= _get(p, "governance_and_budget", "egress_daily_anomaly_threshold_pct") <= 20.0,
     "Detect runaway image pulls, retry storms, and misrouted backups within 20% daily spike."),
    ("EGRESS018", "warning", "Publish weekly unit-egress ($/1M requests & $/TB) showback scorecards",
     lambda p: _get(p, "governance_and_budget", "egress_weekly_showback_enabled") is True,
     "Surface weekly data-transfer unit economics to engineering squads."),
]


def audit_egress_nat_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate all 18 EGRESS rules deterministically and return structured findings + OASIS SARIF 2.1.0."""
    findings: List[Dict[str, str]] = []
    error_count = 0
    warning_count = 0
    for rule_id, level, title, predicate, remediation in RULE_CATALOG:
        try:
            passed = bool(predicate(policy))
        except Exception:
            passed = False
        if not passed:
            findings.append({
                "rule_id": rule_id,
                "level": level,
                "title": title,
                "remediation": remediation,
            })
            if level == "error":
                error_count += 1
            else:
                warning_count += 1

    passed_count = len(RULE_CATALOG) - len(findings)
    score = round((passed_count / len(RULE_CATALOG)) * 100.0, 2)
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "laabe-egress-nat-finops-auditor",
                    "version": "2027.1.0",
                    "rules": [{"id": r[0], "shortDescription": {"text": r[2]}} for r in RULE_CATALOG],
                }
            },
            "results": [
                {
                    "ruleId": f["rule_id"],
                    "level": f["level"],
                    "message": {"text": f"{f['title']} — Remediation: {f['remediation']}"},
                }
                for f in findings
            ],
        }],
    }
    return {
        "passed": error_count == 0 and warning_count == 0,
        "score": score,
        "total_rules": len(RULE_CATALOG),
        "passed_rules": passed_count,
        "error_count": error_count,
        "warning_count": warning_count,
        "findings": findings,
        "sarif": sarif,
    }
