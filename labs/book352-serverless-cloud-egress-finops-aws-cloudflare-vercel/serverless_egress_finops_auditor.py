#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 352 Companion Lab (Lab #129) — Serverless & Cloud Egress FinOps:
Deterministic Policy Auditor (AWS, Cloudflare & Vercel) & OASIS SARIF 2.1.0 Exporter.

Zero third-party dependencies (Python 3.11+ stdlib only). MIT License.
Copyright (c) 2026 QuanTong Master Inc. / Laabe Studio.
"""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class FinOpsRuleMeta:
    rule_id: str
    platform: str
    category: str
    severity: str  # "error" | "warning"
    title: str
    remediation: str


RULE_CATALOG: Dict[str, FinOpsRuleMeta] = {
    "SCEF001": FinOpsRuleMeta(
        "SCEF001", "AWS Lambda", "Bill-Shock Guard", "error",
        "Lambda reserved concurrency caps & recursive invocation loop detection",
        "Set explicit ReservedConcurrency caps on non-critical Lambdas and enable AWS Lambda recursive loop detection.",
    ),
    "SCEF002": FinOpsRuleMeta(
        "SCEF002", "AWS Lambda", "Compute Efficiency", "warning",
        "Graviton arm64 adoption (>=70%), sync timeout <=30s & memory right-sizing (<=1.35x)",
        "Migrate eligible Lambda functions to arm64 Graviton, cap synchronous API timeouts <=30s, and power-tune memory.",
    ),
    "SCEF003": FinOpsRuleMeta(
        "SCEF003", "AWS Networking", "Egress Elimination", "error",
        "VPC Gateway Endpoints for S3/DynamoDB & NAT Gateway egress share <=10%",
        "Attach zero-cost S3 and DynamoDB VPC Gateway Endpoints and eliminate NAT Gateway processing fees for internal AWS traffic.",
    ),
    "SCEF004": FinOpsRuleMeta(
        "SCEF004", "AWS Networking", "Cross-AZ Governance", "error",
        "AZ-aware routing enabled & cross-AZ data transfer share <=15%",
        "Enable topology-aware routing, disable unnecessary cross-zone load balancing on high-chatter services, and colocate replicas.",
    ),
    "SCEF005": FinOpsRuleMeta(
        "SCEF005", "AWS S3/CDN", "Origin Egress", "error",
        "Zero uncached public S3 media egress & CDN cache hit ratio >=85%",
        "Front public buckets with Cloudflare R2 or CDN Origin Shield, restrict direct S3 public reads, and target >=85% cache hit ratio.",
    ),
    "SCEF006": FinOpsRuleMeta(
        "SCEF006", "AWS API Gateway", "Gateway Optimization", "warning",
        "HTTP API v2 or edge-cached REST, brotli/gzip compression & p95 payload <=256KB",
        "Prefer HTTP APIs over REST APIs where feasible (~70% cheaper), enable compression, and trim bloated JSON payloads.",
    ),
    "SCEF007": FinOpsRuleMeta(
        "SCEF007", "AWS Observability", "Log Ingestion FinOps", "warning",
        "CloudWatch Logs retention <=90d, zero infinite log groups & prod debug logging off",
        "Enforce explicit log retention policies (<=90 days), suppress verbose DEBUG logs in production, and sample high-volume access logs.",
    ),
    "SCEF008": FinOpsRuleMeta(
        "SCEF008", "AWS Eventing", "Retry Storm Guard", "error",
        "SQS/EventBridge/Lambda max retries <=3, Dead-Letter Queue & idempotency keys active",
        "Bound async retry attempts to <=3, route poison pills to DLQs immediately, and enforce idempotency keys.",
    ),
    "SCEF009": FinOpsRuleMeta(
        "SCEF009", "Cloudflare Workers", "Edge Compute Budget", "error",
        "Workers p95 CPU time <=30ms, subrequest cap <=20 & recursion guard header enabled",
        "Profile hot Worker loops, cap outbound subrequests <=20, and enforce a custom hop-count header to stop self-invocation loops.",
    ),
    "SCEF010": FinOpsRuleMeta(
        "SCEF010", "Cloudflare R2", "Zero-Egress Offload", "error",
        "Large media/downloads offloaded to R2 ($0 egress) with custom-domain Cache Rules",
        "Serve high-egress blobs via Cloudflare R2 custom domains with aggressive CDN cache rules to prevent Class B operation spikes.",
    ),
    "SCEF011": FinOpsRuleMeta(
        "SCEF011", "Cloudflare State", "KV/D1/DO Amplification", "warning",
        "KV edge cache TTL >=60s, D1/KV batch writes enabled & zero static-read DO wakeups",
        "Avoid per-request KV writes or Durable Object wakeups for static reads; use cacheTtl >=60s and batched SQL writes.",
    ),
    "SCEF012": FinOpsRuleMeta(
        "SCEF012", "Cloudflare Security", "EDoS Protection", "error",
        "WAF rate limiting, Bot Management & origin-bypass block active to stop EDoS bill shock",
        "Lock down cloud origins to Cloudflare IPs/mTLS and enforce strict WAF rate-limit rules against L7 wallet-draining bots.",
    ),
    "SCEF013": FinOpsRuleMeta(
        "SCEF013", "Vercel", "Spend Circuit Breaker", "error",
        "Vercel Spend Management hard cap configured with automated webhook circuit breaker",
        "Configure a hard Spend Management cap in Vercel and attach a webhook that degrades/pauses non-critical traffic before overages.",
    ),
    "SCEF014": FinOpsRuleMeta(
        "SCEF014", "Vercel", "Fast Data Transfer", "error",
        "Vercel bandwidth <=50 GB per 100k reqs, ISR s-maxage >=300s & Brotli enabled",
        "Set Cache-Control s-maxage >=300s with stale-while-revalidate, move large binaries off Vercel, and compress responses.",
    ),
    "SCEF015": FinOpsRuleMeta(
        "SCEF015", "Vercel", "Image Optimization", "error",
        "Vercel Image Optimization <=5000 source images/mo & external CDN for UGC media",
        "Restrict next/image remotePatterns tightly and offload unbounded user-generated images to Cloudflare Images/R2.",
    ),
    "SCEF016": FinOpsRuleMeta(
        "SCEF016", "Vercel", "Fluid Compute", "warning",
        "Fluid Compute enabled, p95 duration <=800ms & zero SSR waterfalls on static routes",
        "Enable Vercel Fluid Compute for concurrent I/O waits, convert marketing routes to SSG/ISR, and eliminate serial SSR fetches.",
    ),
    "SCEF017": FinOpsRuleMeta(
        "SCEF017", "Multi-Cloud FinOps", "Telemetry & Alerting", "error",
        "Cost allocation tags >=95%, anomaly threshold <=20% & alert notification SLA <=15m",
        "Enforce mandatory owner/service/env cost tags via IaC policies and wire real-time cost anomaly alerts to on-call channels.",
    ),
    "SCEF018": FinOpsRuleMeta(
        "SCEF018", "Multi-Cloud FinOps", "CI/CD Cost Gate", "error",
        "Pre-merge monthly cost delta <=10%, SARIF cost gate active & zero unapproved NAT diffs",
        "Block pull requests that introduce >10% forecasted spend jumps or unapproved NAT Gateway/public egress resources.",
    ),
}


@dataclass(frozen=True)
class FinOpsFinding:
    rule_id: str
    platform: str
    category: str
    severity: str
    message: str
    resource: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "platform": self.platform,
            "category": self.category,
            "severity": self.severity,
            "message": self.message,
            "resource": self.resource,
            "remediation": self.remediation,
        }


def build_hardened_finops_policy() -> Dict[str, Any]:
    """Return a bill-shock-proof 2027 AWS + Cloudflare + Vercel FinOps reference posture."""
    return {
        "organization": "Laabe Studio Cloud Platform",
        "environment": "prod-global",
        "aws": {
            "lambda_reserved_concurrency_capped": True,
            "lambda_recursive_loop_detection": True,
            "lambda_arm64_ratio": 0.85,
            "lambda_max_sync_timeout_seconds": 15,
            "lambda_memory_overprovision_ratio": 1.15,
            "vpc_s3_gateway_endpoint_enabled": True,
            "vpc_dynamodb_gateway_endpoint_enabled": True,
            "nat_gateway_egress_ratio": 0.04,
            "az_aware_routing_enabled": True,
            "cross_az_transfer_share": 0.08,
            "public_uncached_s3_egress_enabled": False,
            "cdn_cache_hit_ratio": 0.92,
            "http_api_or_cached_rest": True,
            "api_compression_enabled": True,
            "api_p95_payload_kb": 64,
            "cloudwatch_infinite_retention_groups": 0,
            "cloudwatch_max_retention_days": 30,
            "prod_debug_logging_enabled": False,
            "async_max_retries": 2,
            "dlq_configured": True,
            "idempotency_enforced": True,
        },
        "cloudflare": {
            "workers_p95_cpu_ms": 12.0,
            "workers_max_subrequests": 8,
            "workers_recursion_guard_header": True,
            "r2_media_offload_enabled": True,
            "r2_custom_domain_cache_rules": True,
            "s3_egress_bleed_gb_monthly": 0.0,
            "kv_edge_cache_ttl_seconds": 300,
            "d1_kv_batch_writes_enabled": True,
            "static_read_do_wakeups": 0,
            "waf_rate_limiting_enabled": True,
            "bot_management_enabled": True,
            "origin_bypass_blocked": True,
        },
        "vercel": {
            "spend_management_hard_cap_usd": 500.0,
            "spend_webhook_circuit_breaker_active": True,
            "bandwidth_gb_per_100k_req": 18.0,
            "isr_s_maxage_seconds": 600,
            "brotli_compression_enabled": True,
            "image_opt_source_images_monthly": 1200,
            "ugc_external_image_cdn_enabled": True,
            "fluid_compute_enabled": True,
            "p95_function_duration_ms": 240,
            "ssr_waterfall_on_static_routes": False,
        },
        "finops_governance": {
            "tagged_spend_ratio": 0.98,
            "anomaly_threshold_pct": 15.0,
            "alert_notification_sla_minutes": 5,
            "monthly_forecast_delta_pct": 3.5,
            "sarif_cost_gate_enabled": True,
            "unapproved_nat_egress_diffs": 0,
        },
    }


def clone_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    return copy.deepcopy(policy)


def _add(findings: List[FinOpsFinding], rule_id: str, message: str, resource: str) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        FinOpsFinding(
            rule_id=meta.rule_id,
            platform=meta.platform,
            category=meta.category,
            severity=meta.severity,
            message=message,
            resource=resource,
            remediation=meta.remediation,
        )
    )


def audit_serverless_finops_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Run all 18 deterministic Serverless & Cloud Egress FinOps rules across AWS, Cloudflare & Vercel."""
    findings: List[FinOpsFinding] = []
    aws = policy.get("aws", {})
    cf = policy.get("cloudflare", {})
    vc = policy.get("vercel", {})
    gov = policy.get("finops_governance", {})

    if not aws.get("lambda_reserved_concurrency_capped") or not aws.get("lambda_recursive_loop_detection"):
        _add(findings, "SCEF001", "AWS Lambda missing reserved concurrency cap or recursive loop protection.", "aws.lambda.concurrency")

    if (
        float(aws.get("lambda_arm64_ratio", 0.0)) < 0.70
        or int(aws.get("lambda_max_sync_timeout_seconds", 999)) > 30
        or float(aws.get("lambda_memory_overprovision_ratio", 9.9)) > 1.35
    ):
        _add(findings, "SCEF002", "AWS Lambda compute inefficiency: arm64 < 70%, sync timeout > 30s, or memory overprovisioned > 1.35x.", "aws.lambda.sizing")

    if (
        not aws.get("vpc_s3_gateway_endpoint_enabled")
        or not aws.get("vpc_dynamodb_gateway_endpoint_enabled")
        or float(aws.get("nat_gateway_egress_ratio", 1.0)) > 0.10
    ):
        _add(findings, "SCEF003", "AWS NAT Gateway waste: missing S3/DynamoDB VPC Gateway Endpoints or NAT egress ratio > 10%.", "aws.networking.nat")

    if not aws.get("az_aware_routing_enabled") or float(aws.get("cross_az_transfer_share", 1.0)) > 0.15:
        _add(findings, "SCEF004", "AWS cross-AZ data transfer leak: AZ-aware routing off or cross-AZ share > 15%.", "aws.networking.cross_az")

    if aws.get("public_uncached_s3_egress_enabled", True) or float(aws.get("cdn_cache_hit_ratio", 0.0)) < 0.85:
        _add(findings, "SCEF005", "Uncached public S3 egress detected or CDN cache hit ratio < 85%.", "aws.s3.egress")

    if (
        not aws.get("http_api_or_cached_rest")
        or not aws.get("api_compression_enabled")
        or int(aws.get("api_p95_payload_kb", 9999)) > 256
    ):
        _add(findings, "SCEF006", "API Gateway cost bloat: uncached REST API, compression disabled, or p95 payload > 256 KB.", "aws.apigateway")

    if (
        int(aws.get("cloudwatch_infinite_retention_groups", 1)) > 0
        or int(aws.get("cloudwatch_max_retention_days", 999)) > 90
        or aws.get("prod_debug_logging_enabled", True)
    ):
        _add(findings, "SCEF007", "CloudWatch Logs cost leak: infinite retention groups, retention > 90d, or prod DEBUG logs active.", "aws.cloudwatch.logs")

    if (
        int(aws.get("async_max_retries", 99)) > 3
        or not aws.get("dlq_configured")
        or not aws.get("idempotency_enforced")
    ):
        _add(findings, "SCEF008", "Async retry storm exposure: retries > 3, missing DLQ, or idempotency disabled.", "aws.eventing.retries")

    if (
        float(cf.get("workers_p95_cpu_ms", 999.0)) > 30.0
        or int(cf.get("workers_max_subrequests", 999)) > 20
        or not cf.get("workers_recursion_guard_header")
    ):
        _add(findings, "SCEF009", "Cloudflare Workers budget exceeded: p95 CPU > 30ms, subrequests > 20, or missing recursion guard.", "cloudflare.workers")

    if (
        not cf.get("r2_media_offload_enabled")
        or not cf.get("r2_custom_domain_cache_rules")
        or float(cf.get("s3_egress_bleed_gb_monthly", 999.0)) > 50.0
    ):
        _add(findings, "SCEF010", "Cloudflare R2 zero-egress offload incomplete or >50 GB/mo S3 egress bleed remains.", "cloudflare.r2")

    if (
        int(cf.get("kv_edge_cache_ttl_seconds", 0)) < 60
        or not cf.get("d1_kv_batch_writes_enabled")
        or int(cf.get("static_read_do_wakeups", 1)) > 0
    ):
        _add(findings, "SCEF011", "Cloudflare state amplification: KV cacheTtl < 60s, unbatched writes, or DO wakeups on static reads.", "cloudflare.state")

    if (
        not cf.get("waf_rate_limiting_enabled")
        or not cf.get("bot_management_enabled")
        or not cf.get("origin_bypass_blocked")
    ):
        _add(findings, "SCEF012", "EDoS vulnerability: missing WAF rate limiting, bot management, or origin-bypass lock.", "cloudflare.waf_edos")

    if float(vc.get("spend_management_hard_cap_usd", 0.0)) <= 0.0 or not vc.get("spend_webhook_circuit_breaker_active"):
        _add(findings, "SCEF013", "Vercel bill-shock risk: no hard Spend Management cap or missing webhook circuit breaker.", "vercel.spend_cap")

    if (
        float(vc.get("bandwidth_gb_per_100k_req", 999.0)) > 50.0
        or int(vc.get("isr_s_maxage_seconds", 0)) < 300
        or not vc.get("brotli_compression_enabled")
    ):
        _add(findings, "SCEF014", "Vercel Fast Data Transfer overage risk: bandwidth > 50GB/100k req, ISR < 300s, or Brotli off.", "vercel.bandwidth")

    if int(vc.get("image_opt_source_images_monthly", 999999)) > 5000 or not vc.get("ugc_external_image_cdn_enabled"):
        _add(findings, "SCEF015", "Vercel Image Optimization bill-shock risk: >5000 source images/mo or UGC not offloaded.", "vercel.image_opt")

    if (
        not vc.get("fluid_compute_enabled")
        or int(vc.get("p95_function_duration_ms", 9999)) > 800
        or vc.get("ssr_waterfall_on_static_routes", True)
    ):
        _add(findings, "SCEF016", "Vercel compute waste: Fluid Compute off, p95 duration > 800ms, or SSR waterfall on static routes.", "vercel.compute")

    if (
        float(gov.get("tagged_spend_ratio", 0.0)) < 0.95
        or float(gov.get("anomaly_threshold_pct", 999.0)) > 20.0
        or int(gov.get("alert_notification_sla_minutes", 999)) > 15
    ):
        _add(findings, "SCEF017", "FinOps observability gap: tagged spend < 95%, anomaly threshold > 20%, or alert SLA > 15m.", "finops.telemetry")

    if (
        float(gov.get("monthly_forecast_delta_pct", 999.0)) > 10.0
        or not gov.get("sarif_cost_gate_enabled")
        or int(gov.get("unapproved_nat_egress_diffs", 1)) > 0
    ):
        _add(findings, "SCEF018", "CI/CD cost regression gate triggered: forecast jump > 10%, SARIF gate off, or unapproved NAT/egress diff.", "finops.cicd_gate")

    error_count = sum(1 for f in findings if f.severity == "error")
    warning_count = sum(1 for f in findings if f.severity == "warning")
    score = max(0, 100 - error_count * 7 - warning_count * 4)

    return {
        "organization": policy.get("organization", "unknown"),
        "environment": policy.get("environment", "unknown"),
        "total_rules": len(RULE_CATALOG),
        "finding_count": len(findings),
        "error_count": error_count,
        "warning_count": warning_count,
        "finops_score": score,
        "passed": len(findings) == 0,
        "findings": [f.to_dict() for f in findings],
        "sarif": to_sarif_210(findings, artifact_uri="finops/serverless_egress_policy.json"),
    }


def to_sarif_210(
    findings: List[FinOpsFinding],
    artifact_uri: str = "finops/serverless_egress_policy.json",
) -> Dict[str, Any]:
    """Export findings to OASIS SARIF 2.1.0 for CI/CD PR annotations."""
    rules_payload = [
        {
            "id": m.rule_id,
            "name": f"{m.platform.replace(' ', '').replace('/', '')}_{m.rule_id}",
            "shortDescription": {"text": m.title},
            "help": {"text": m.remediation},
            "properties": {"platform": m.platform, "category": m.category},
        }
        for m in RULE_CATALOG.values()
    ]
    results_payload = [
        {
            "ruleId": f.rule_id,
            "level": f.severity,
            "message": {"text": f"[{f.platform} / {f.category}] {f.message}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri},
                        "region": {"startLine": idx},
                    }
                }
            ],
            "properties": {"resource": f.resource, "platform": f.platform},
        }
        for idx, f in enumerate(findings, start=1)
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeStudioServerlessEgressFinOpsAuditor",
                        "version": "2.33.0",
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }


if __name__ == "__main__":
    rep = audit_serverless_finops_policy(build_hardened_finops_policy())
    print(json.dumps({k: v for k, v in rep.items() if k != "sarif"}, indent=2))
