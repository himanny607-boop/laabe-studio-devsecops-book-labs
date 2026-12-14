#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 371 Companion Lab (Lab #138): Observability FinOps Policy Auditor
18 deterministic rules (OBSF001..OBSF018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_observability_finops_policy() -> Dict[str, Any]:
    return {
        "cardinality_guardrails": {
            "drop_unbounded_pod_uid_labels": True,
            "max_unique_series_per_metric": 15000,
            "disallow_user_id_in_metric_tags": True,
            "histogram_bucket_cap_le_12": True,
            "prometheus_relabel_drop_regex_enabled": True,
        },
        "otel_and_sampling": {
            "tail_based_sampling_enabled": True,
            "always_sample_errors_and_slow_traces": True,
            "healthy_trace_sample_rate_pct": 5.0,
            "otel_collector_batch_compression_zstd": True,
            "drop_healthcheck_and_metrics_spans": True,
        },
        "log_and_metric_tiering": {
            "log_exclusion_filters_enabled": True,
            "hot_index_retention_max_days": 7,
            "cold_archive_object_storage_enabled": True,
            "pii_pan_token_scrubbing_at_collector": True,
            "recording_rules_for_dashboards": True,
        },
        "finops_governance": {
            "team_cost_allocation_tag_required": True,
            "anomaly_spend_circuit_breaker_enabled": True,
            "monthly_budget_forecast_alert_pct": 80,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("OBSF001", "error", "Drop ephemeral pod_uid/container_id labels before TSDB ingestion", lambda p: _get(p, "cardinality_guardrails", "drop_unbounded_pod_uid_labels") is True, "Configure metric_relabel_configs to drop ephemeral pod_uid and container_id tags."),
    ("OBSF002", "error", "Cap unique active time series per metric <= 25,000", lambda p: isinstance(_get(p, "cardinality_guardrails", "max_unique_series_per_metric"), (int, float)) and 100 <= _get(p, "cardinality_guardrails", "max_unique_series_per_metric") <= 25000, "Enforce max_unique_series_per_metric <= 25,000 in collector cardinality limiter."),
    ("OBSF003", "error", "Disallow user_id, email, or UUID attributes in metric tags", lambda p: _get(p, "cardinality_guardrails", "disallow_user_id_in_metric_tags") is True, "Move high-cardinality identifiers from metrics to sampled traces/logs."),
    ("OBSF004", "warning", "Cap Prometheus/OTel explicit histogram buckets <= 12 per metric", lambda p: _get(p, "cardinality_guardrails", "histogram_bucket_cap_le_12") is True, "Limit histogram buckets or migrate to native exponential histograms."),
    ("OBSF005", "warning", "Enable Prometheus/OTel relabel drop regex for unused go_*/process_* metrics", lambda p: _get(p, "cardinality_guardrails", "prometheus_relabel_drop_regex_enabled") is True, "Drop unused runtime metrics at scrape time before remote_write."),
    ("OBSF006", "error", "Enable tail-based trace sampling at OTel gateway collector", lambda p: _get(p, "otel_and_sampling", "tail_based_sampling_enabled") is True, "Replace blind 100% ingestion with stateful tail-based sampling."),
    ("OBSF007", "error", "Preserve 100% of ERROR and p99 slow traces in tail sampler", lambda p: _get(p, "otel_and_sampling", "always_sample_errors_and_slow_traces") is True, "Configure status_code=ERROR and latency policies with 100% retention."),
    ("OBSF008", "warning", "Bound healthy baseline trace sampling rate between 1% and 10%", lambda p: isinstance(_get(p, "otel_and_sampling", "healthy_trace_sample_rate_pct"), (int, float)) and 1.0 <= _get(p, "otel_and_sampling", "healthy_trace_sample_rate_pct") <= 10.0, "Set healthy_trace_sample_rate_pct between 1.0% and 10.0%."),
    ("OBSF009", "warning", "Enable zstd batch compression on OTel exporters", lambda p: _get(p, "otel_and_sampling", "otel_collector_batch_compression_zstd") is True, "Reduce cross-AZ egress and collector memory pressure via zstd batching."),
    ("OBSF010", "warning", "Filter /healthz, /readyz, and /metrics spans before backend export", lambda p: _get(p, "otel_and_sampling", "drop_healthcheck_and_metrics_spans") is True, "Drop synthetic liveness/readiness probe spans at collector filter processor."),
    ("OBSF011", "error", "Enable log exclusion filters for noisy DEBUG/INFO static-asset logs", lambda p: _get(p, "log_and_metric_tiering", "log_exclusion_filters_enabled") is True, "Exclude DEBUG/INFO noise from hot log indexing while preserving errors."),
    ("OBSF012", "error", "Cap hot log index retention <= 14 days", lambda p: isinstance(_get(p, "log_and_metric_tiering", "hot_index_retention_max_days"), (int, float)) and 1 <= _get(p, "log_and_metric_tiering", "hot_index_retention_max_days") <= 14, "Keep hot searchable index <= 14 days and tier older logs to object storage."),
    ("OBSF013", "warning", "Route raw logs to cold S3/R2 archive with on-demand rehydration", lambda p: _get(p, "log_and_metric_tiering", "cold_archive_object_storage_enabled") is True, "Enable S3/R2 Parquet/JSONL log archiving at $0.015-$0.023/GB."),
    ("OBSF014", "error", "Scrub PII, PAN, and bearer tokens in OTel collector before export", lambda p: _get(p, "log_and_metric_tiering", "pii_pan_token_scrubbing_at_collector") is True, "Apply redactionprocessor on all spans and log bodies prior to SaaS egress."),
    ("OBSF015", "warning", "Pre-compute high-fanout dashboard queries via recording rules", lambda p: _get(p, "log_and_metric_tiering", "recording_rules_for_dashboards") is True, "Replace expensive PromQL/Datadog rollups with pre-aggregated recording rules."),
    ("OBSF016", "error", "Require cost_center and service_tier tags for FinOps chargeback", lambda p: _get(p, "finops_governance", "team_cost_allocation_tag_required") is True, "Enforce team and service_tier resource attributes via OTel resource processor."),
    ("OBSF017", "error", "Enable automated spend-spike circuit breaker for runaway custom metrics", lambda p: _get(p, "finops_governance", "anomaly_spend_circuit_breaker_enabled") is True, "Shed non-critical custom metrics when hourly cardinality spikes > 3x."),
    ("OBSF018", "warning", "Trigger monthly observability budget forecast alert at 70%..90%", lambda p: isinstance(_get(p, "finops_governance", "monthly_budget_forecast_alert_pct"), (int, float)) and 70 <= _get(p, "finops_governance", "monthly_budget_forecast_alert_pct") <= 90, "Alert engineering owners when projected monthly spend hits 70%-90%."),
]


def audit_observability_finops_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(policy, dict):
        policy = {}
    findings: List[Dict[str, Any]] = []
    sarif_results: List[Dict[str, Any]] = []
    blocking_failed = False

    for rule_id, level, title, predicate, remediation in RULE_CATALOG:
        ok = False
        try:
            ok = bool(predicate(policy))
        except Exception:
            ok = False
        if not ok:
            if level == "error":
                blocking_failed = True
            findings.append({
                "rule_id": rule_id,
                "level": level,
                "title": title,
                "remediation": remediation,
            })
            sarif_results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{title} — {remediation}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "observability-finops-policy.json"}}}],
            })

    total = len(RULE_CATALOG)
    failed = len(findings)
    score = round(((total - failed) / total) * 100)
    return {
        "passed": failed == 0,
        "blocking_failed": blocking_failed,
        "score": score,
        "total_rules": total,
        "failed_rules": failed,
        "findings": findings,
        "sarif": {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Laabe Observability FinOps Auditor",
                            "version": "2.38.0",
                            "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        }
                    },
                    "results": sarif_results,
                }
            ],
        },
    }
