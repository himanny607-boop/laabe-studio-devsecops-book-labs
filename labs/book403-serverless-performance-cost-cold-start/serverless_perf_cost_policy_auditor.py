#!/usr/bin/env python3
"""Serverless Performance & Cost Engineering static policy auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("SPCE001", "error", "Arm64GravitonRuntime", "Critical functions must run on arm64/Graviton architecture for >=20% price-perf gain."),
    ("SPCE002", "error", "BundleSizeCeiling", "Deployment artifact bundle size must stay <= 15.0 MB after tree-shaking."),
    ("SPCE003", "error", "ColdStartSloP99", "Cold-start p99 latency target must stay <= 250 ms."),
    ("SPCE004", "error", "SnapStartOrWarmCheckpoint", "JVM/CLR or heavy runtimes must enable SnapStart/CRaC or provisioned warm checkpoints."),
    ("SPCE005", "error", "MemoryRightSizingBounds", "Configured memory_mb must be >= 256 and <= 3008 within Pareto efficiency band."),
    ("SPCE006", "error", "HttpKeepAlivePooling", "Outbound HTTP/SDK clients must enable TCP/TLS keep-alive connection reuse."),
    ("SPCE007", "error", "DatabaseProxyPooling", "Relational DB workloads must route through RDS Proxy / PgBouncer / Data API."),
    ("SPCE008", "error", "VpcPrivateLinkOverNat", "VPC-attached functions must use PrivateLink/VPC endpoints instead of NAT Gateway hops."),
    ("SPCE009", "error", "AsyncQueueDecoupling", "Non-interactive heavy mutations must decouple via SQS/EventBridge with DLQ."),
    ("SPCE010", "error", "IdempotentRetryWithJitter", "Retries must be capped <= 3 with exponential backoff and full jitter plus idempotency keys."),
    ("SPCE011", "error", "LeastPrivilegeFunctionRole", "Each function must bind a dedicated least-privilege IAM role without wildcard actions."),
    ("SPCE012", "error", "ReservedConcurrencyCap", "Functions must declare reserved_concurrency <= 500 to prevent account exhaustion."),
    ("SPCE013", "warning", "TailBasedTraceSampling", "Distributed tracing head-sampling must stay <= 10.0% with tail-sampling on errors."),
    ("SPCE014", "warning", "EphemeralTmpCeiling", "Ephemeral /tmp storage allocation must stay <= 1024 MB to avoid cold-volume penalty."),
    ("SPCE015", "warning", "LogRetentionFinOps", "CloudWatch/Log retention must be bounded <= 30 days with structured JSON."),
    ("SPCE016", "warning", "CostPerMillionCap", "Projected cost per 1M invocations must stay <= $1.80 USD."),
    ("SPCE017", "warning", "MandatoryFinOpsTags", "Workload must include service, owner, cost_center, and env tags."),
    ("SPCE018", "warning", "WeeklyLoadRehearsal", "Automated cold-start & memory regression sweep must run every <= 7 days."),
]


def build_hardened_serverless_policy() -> dict[str, Any]:
    """Return a compliant 2027 Serverless Performance & Cost policy manifest."""
    return {
        "service": "checkout-edge-worker",
        "architecture": "arm64",
        "bundle_size_mb": 6.4,
        "cold_start_p99_ms": 142.0,
        "snapstart_enabled": True,
        "memory_mb": 1024,
        "http_keepalive_enabled": True,
        "db_proxy_enabled": True,
        "vpc_privatelink_enabled": True,
        "nat_gateway_egress_enabled": False,
        "async_dlq_enabled": True,
        "max_retries": 3,
        "jitter_enabled": True,
        "idempotency_enabled": True,
        "dedicated_least_privilege_iam": True,
        "wildcard_iam_actions": False,
        "reserved_concurrency": 250,
        "trace_head_sampling_pct": 5.0,
        "tail_sampling_errors": True,
        "ephemeral_tmp_mb": 512,
        "log_retention_days": 14,
        "structured_json_logs": True,
        "cost_per_million_usd": 0.94,
        "tags": {
            "service": "checkout-edge-worker",
            "owner": "platform-finops",
            "cost_center": "cc-4030",
            "env": "prod",
        },
        "regression_sweep_interval_days": 7,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "SPCE001": lambda p: p.get("architecture") == "arm64",
        "SPCE002": lambda p: float(p.get("bundle_size_mb", 999.0)) <= 15.0,
        "SPCE003": lambda p: float(p.get("cold_start_p99_ms", 9999.0)) <= 250.0,
        "SPCE004": lambda p: bool(p.get("snapstart_enabled")),
        "SPCE005": lambda p: 256 <= int(p.get("memory_mb", 0)) <= 3008,
        "SPCE006": lambda p: bool(p.get("http_keepalive_enabled")),
        "SPCE007": lambda p: bool(p.get("db_proxy_enabled")),
        "SPCE008": lambda p: bool(p.get("vpc_privatelink_enabled")) and not bool(p.get("nat_gateway_egress_enabled")),
        "SPCE009": lambda p: bool(p.get("async_dlq_enabled")),
        "SPCE010": lambda p: int(p.get("max_retries", 99)) <= 3 and bool(p.get("jitter_enabled")) and bool(p.get("idempotency_enabled")),
        "SPCE011": lambda p: bool(p.get("dedicated_least_privilege_iam")) and not bool(p.get("wildcard_iam_actions")),
        "SPCE012": lambda p: 1 <= int(p.get("reserved_concurrency", 0)) <= 500,
        "SPCE013": lambda p: float(p.get("trace_head_sampling_pct", 100.0)) <= 10.0 and bool(p.get("tail_sampling_errors")),
        "SPCE014": lambda p: int(p.get("ephemeral_tmp_mb", 9999)) <= 1024,
        "SPCE015": lambda p: int(p.get("log_retention_days", 999)) <= 30 and bool(p.get("structured_json_logs")),
        "SPCE016": lambda p: float(p.get("cost_per_million_usd", 99.0)) <= 1.80,
        "SPCE017": lambda p: all(bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")),
        "SPCE018": lambda p: int(p.get("regression_sweep_interval_days", 99)) <= 7,
    }
    findings: list[tuple[str, str, str, str]] = []
    for rid, sev, name, msg in RULE_CATALOG:
        if not checks[rid](policy):
            findings.append((rid, sev, name, msg))
    return findings


def audit_serverless_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit manifest against all 18 SPCE rules and compute score."""
    findings = _check_rules(policy)
    errors = [f for f in findings if f[1] == "error"]
    warnings = [f for f in findings if f[1] == "warning"]
    penalty = len(errors) * 8 + len(warnings) * 3
    score = max(0, 100 - penalty)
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


def export_serverless_sarif(policy: dict[str, Any], uri: str = "serverless-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_serverless_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-serverless-perf-cost-auditor",
                        "version": "2.46.0",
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
    "SPCE001": lambda p: p.__setitem__("architecture", "x86_64"),
    "SPCE002": lambda p: p.__setitem__("bundle_size_mb", 42.5),
    "SPCE003": lambda p: p.__setitem__("cold_start_p99_ms", 680.0),
    "SPCE004": lambda p: p.__setitem__("snapstart_enabled", False),
    "SPCE005": lambda p: p.__setitem__("memory_mb", 128),
    "SPCE006": lambda p: p.__setitem__("http_keepalive_enabled", False),
    "SPCE007": lambda p: p.__setitem__("db_proxy_enabled", False),
    "SPCE008": lambda p: p.__setitem__("nat_gateway_egress_enabled", True),
    "SPCE009": lambda p: p.__setitem__("async_dlq_enabled", False),
    "SPCE010": lambda p: p.__setitem__("jitter_enabled", False),
    "SPCE011": lambda p: p.__setitem__("wildcard_iam_actions", True),
    "SPCE012": lambda p: p.__setitem__("reserved_concurrency", 1500),
    "SPCE013": lambda p: p.__setitem__("trace_head_sampling_pct", 50.0),
    "SPCE014": lambda p: p.__setitem__("ephemeral_tmp_mb", 4096),
    "SPCE015": lambda p: p.__setitem__("log_retention_days", 365),
    "SPCE016": lambda p: p.__setitem__("cost_per_million_usd", 4.95),
    "SPCE017": lambda p: p["tags"].pop("cost_center", None),
    "SPCE018": lambda p: p.__setitem__("regression_sweep_interval_days", 30),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_serverless_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
