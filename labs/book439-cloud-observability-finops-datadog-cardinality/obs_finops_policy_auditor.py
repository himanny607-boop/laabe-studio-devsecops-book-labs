#!/usr/bin/env python3
"""Cloud Observability FinOps 18-rule static auditor + OASIS SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("OBSF001", "error", "TailBasedSamplingEnabled", "OTel Collector tail-based sampling must retain 100% errors/slow traces and cap healthy baseline <= 10%."),
    ("OBSF002", "error", "HighCardinalityTagLimitEnforced", "Unbounded labels (user_id, request_id, uuid) must be stripped so active series per metric stay <= 500."),
    ("OBSF003", "error", "VerboseLogNoiseDropRulesEnabled", "Collector drop rules must filter >= 55% of debug, healthcheck, and 2xx ELB log noise before ingest."),
    ("OBSF004", "error", "ZeroPlaintextPiiAndSecretsInTelemetry", "OTLP spans, logs, and Datadog exports must redact API keys, Bearer tokens, and PII."),
    ("OBSF005", "error", "CustomMetricBudgetPerServiceCapped", "Active custom metrics per service must remain <= 250 via CI cardinality admission gates."),
    ("OBSF006", "error", "HotLogRetentionDaysCapped", "Hot searchable log retention must stay <= 14 days with cold ZSTD Parquet archive to S3/R2."),
    ("OBSF007", "error", "TelemetrySpikeCircuitBreakerEnabled", "Per-service telemetry ingest circuit breakers must cap bursts <= 3.0x rolling baseline."),
    ("OBSF008", "error", "OrphanedDashboardAndMetricPurgeCap", "Zero-query custom metrics and stale alerts must be pruned within <= 30 days."),
    ("OBSF009", "error", "OtelEdgePreAggregationEnabled", "Histograms and counters must pre-aggregate inside OTel Collectors before upstream vendor egress."),
    ("OBSF010", "error", "ApmIndexedSpanRetentionCapped", "Indexed APM spans must stay <= 15% of total spans via dynamic retention filters."),
    ("OBSF011", "error", "HmacObsFinOpsLedgerEnabled", "Sampling policies, drop filters, and budget overrides must anchor in an HMAC-SHA256 ledger."),
    ("OBSF012", "error", "HistogramBucketCountCapped", "Prometheus and OTel explicit histogram buckets must stay <= 16 per metric."),
    ("OBSF013", "warning", "ObservabilitySpendToInfraRatioCapped", "Total observability spend must remain <= 8.0% of overall cloud infrastructure spend."),
    ("OBSF014", "warning", "LogToMetricsConversionEnabled", "High-volume repetitive access logs must convert into low-cardinality metrics at the Collector edge."),
    ("OBSF015", "warning", "OtlpZstdCompressionEnabled", "OTLP gRPC exporters must enable zstd compression for >= 65% wire payload savings."),
    ("OBSF016", "warning", "HostAndContainerBillingReconciled", "Vendor high-water-mark host/container billing variance vs. active nodes must stay <= 3.0%."),
    ("OBSF017", "warning", "MandatoryObsFinOpsAttributionTags", "Every telemetry pipeline must carry service, owner, cost_center, and env attribution tags."),
    ("OBSF018", "warning", "WeeklyCardinalityAndLogSweepCadence", "Automated high-cardinality metric and log volume audits must run <= every 7 days."),
]


def build_hardened_obs_finops_policy() -> dict[str, Any]:
    """Return a compliant 2027 Cloud Observability FinOps policy manifest."""
    return {
        "cluster_name": "laabe-obs-finops-prod",
        "tail_sampling_healthy_pct": 8.0,
        "max_active_series_per_metric": 320,
        "noise_log_drop_pct": 68.0,
        "telemetry_secret_redaction": True,
        "custom_metrics_per_service": 180,
        "hot_log_retention_days": 10,
        "ingest_spike_cap_multiplier": 2.5,
        "orphan_metric_purge_days": 21,
        "otel_edge_aggregation": True,
        "apm_indexed_span_pct": 12.0,
        "hmac_obs_ledger_enabled": True,
        "histogram_bucket_count": 12,
        "obs_to_infra_spend_pct": 5.8,
        "log_to_metrics_enabled": True,
        "otlp_zstd_compression": True,
        "vendor_hwm_variance_pct": 1.4,
        "tags": {
            "service": "checkout-telemetry",
            "owner": "obs-finops-sre",
            "cost_center": "cc-5200-obs",
            "env": "production",
        },
        "cardinality_sweep_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "OBSF001": lambda p: 0.5 <= float(p.get("tail_sampling_healthy_pct", 100.0)) <= 10.0,
        "OBSF002": lambda p: 1 <= int(p.get("max_active_series_per_metric", 999999)) <= 500,
        "OBSF003": lambda p: float(p.get("noise_log_drop_pct", 0.0)) >= 55.0,
        "OBSF004": lambda p: bool(p.get("telemetry_secret_redaction")),
        "OBSF005": lambda p: 1 <= int(p.get("custom_metrics_per_service", 9999)) <= 250,
        "OBSF006": lambda p: 1 <= int(p.get("hot_log_retention_days", 999)) <= 14,
        "OBSF007": lambda p: 1.0 <= float(p.get("ingest_spike_cap_multiplier", 99.0)) <= 3.0,
        "OBSF008": lambda p: 1 <= int(p.get("orphan_metric_purge_days", 999)) <= 30,
        "OBSF009": lambda p: bool(p.get("otel_edge_aggregation")),
        "OBSF010": lambda p: 1.0 <= float(p.get("apm_indexed_span_pct", 100.0)) <= 15.0,
        "OBSF011": lambda p: bool(p.get("hmac_obs_ledger_enabled")),
        "OBSF012": lambda p: 1 <= int(p.get("histogram_bucket_count", 99)) <= 16,
        "OBSF013": lambda p: 0.1 <= float(p.get("obs_to_infra_spend_pct", 99.0)) <= 8.0,
        "OBSF014": lambda p: bool(p.get("log_to_metrics_enabled")),
        "OBSF015": lambda p: bool(p.get("otlp_zstd_compression")),
        "OBSF016": lambda p: 0.0 <= float(p.get("vendor_hwm_variance_pct", 99.0)) <= 3.0,
        "OBSF017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")
        ),
        "OBSF018": lambda p: 1 <= int(p.get("cardinality_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_obs_finops_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Cloud Observability FinOps policy manifest against 18 OBSF rules."""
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


def export_obs_finops_sarif(policy: dict[str, Any], uri: str = "obs-finops-policy.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON payload."""
    audit = audit_obs_finops_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-cloud-observability-finops-auditor",
                        "version": "2.55.0",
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
    "OBSF001": lambda p: p.__setitem__("tail_sampling_healthy_pct", 100.0),
    "OBSF002": lambda p: p.__setitem__("max_active_series_per_metric", 48000),
    "OBSF003": lambda p: p.__setitem__("noise_log_drop_pct", 12.0),
    "OBSF004": lambda p: p.__setitem__("telemetry_secret_redaction", False),
    "OBSF005": lambda p: p.__setitem__("custom_metrics_per_service", 1900),
    "OBSF006": lambda p: p.__setitem__("hot_log_retention_days", 90),
    "OBSF007": lambda p: p.__setitem__("ingest_spike_cap_multiplier", 18.0),
    "OBSF008": lambda p: p.__setitem__("orphan_metric_purge_days", 180),
    "OBSF009": lambda p: p.__setitem__("otel_edge_aggregation", False),
    "OBSF010": lambda p: p.__setitem__("apm_indexed_span_pct", 85.0),
    "OBSF011": lambda p: p.__setitem__("hmac_obs_ledger_enabled", False),
    "OBSF012": lambda p: p.__setitem__("histogram_bucket_count", 64),
    "OBSF013": lambda p: p.__setitem__("obs_to_infra_spend_pct", 24.5),
    "OBSF014": lambda p: p.__setitem__("log_to_metrics_enabled", False),
    "OBSF015": lambda p: p.__setitem__("otlp_zstd_compression", False),
    "OBSF016": lambda p: p.__setitem__("vendor_hwm_variance_pct", 19.0),
    "OBSF017": lambda p: p["tags"].pop("cost_center", None),
    "OBSF018": lambda p: p.__setitem__("cardinality_sweep_days", 45),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened Observability FinOps policy and inject a single violation."""
    p = deepcopy(build_hardened_obs_finops_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
