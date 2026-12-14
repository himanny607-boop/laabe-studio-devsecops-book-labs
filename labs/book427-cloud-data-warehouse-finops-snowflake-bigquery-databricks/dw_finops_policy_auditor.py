#!/usr/bin/env python3
"""Cloud Data Warehouse FinOps (Snowflake, BigQuery, Databricks) 18-rule auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("DWFO001", "error", "SnowflakeAutoSuspendWithin60s", "Snowflake virtual warehouses must set AUTO_SUSPEND <= 60 seconds to prevent idle credit burn."),
    ("DWFO002", "error", "WarehouseQueryTimeoutCapped", "SQL statement timeout must be capped at <= 300 seconds across interactive and BI warehouses."),
    ("DWFO003", "error", "BigQueryPartitionFilterRequired", "BigQuery fact tables must enforce require_partition_filter=true to block full-table scans."),
    ("DWFO04", "error", "BigQuerySlotAutoscalingCapped", "BigQuery Enterprise slot reservations must enforce explicit max_slots caps and per-project quotas."),
    ("DWFO005", "error", "DatabricksClusterAutoTermination15m", "Databricks all-purpose and SQL clusters must auto-terminate within <= 15 idle minutes."),
    ("DWFO006", "error", "DatabricksPhotonAndSpotPolicy", "Databricks batch/ETL worker pools must enable Photon acceleration and Spot fallback guardrails."),
    ("DWFO007", "error", "DeltaTableVacuumRetentionWithin7d", "Delta Lake and Iceberg tables must run VACUUM/snapshot expiration with <= 7-day retention."),
    ("DWFO008", "error", "SnowflakeTimeTravelRetentionCapped", "High-churn staging/transient Snowflake tables must cap Time-Travel retention at <= 7 days."),
    ("DWFO009", "error", "ZeroSecretsInQueryLogsAndTags", "Warehouse query history, tags, and cost exports must redact API keys, tokens, and PII."),
    ("DWFO010", "error", "SelectStarAndUnboundedScanBlocked", "Production BI/ETL pipelines must block unbounded SELECT * scans without LIMIT or partition predicates."),
    ("DWFO011", "error", "HmacChargebackLedgerEnabled", "Departmental FinOps chargeback postings must anchor into an immutable HMAC-SHA256 ledger."),
    ("DWFO012", "error", "MultiClusterMaxScaleCapEnforced", "Snowflake multi-cluster warehouses must enforce max_cluster_count <= 4 with Economy scaling."),
    ("DWFO013", "warning", "ReservedCapacityCommitmentFloor", "Steady-state Snowflake/BigQuery/Databricks baseload must maintain >= 65% committed discount coverage."),
    ("DWFO014", "warning", "StorageColdTieringRatioFloor", "Historical warehouse partitions > 90 days old must tier >= 45% of cold bytes to archival storage."),
    ("DWFO015", "warning", "PartitionPruningEfficiencyFloor", "Analytical queries across Snowflake micro-partitions and BigQuery must achieve >= 85% pruning efficiency."),
    ("DWFO016", "warning", "QueryResultCacheHitRateFloor", "BI and dashboard workloads must sustain >= 35% result-set or BI Engine cache hit ratio."),
    ("DWFO017", "warning", "MandatoryFinOpsAttributionTags", "Every warehouse, reservation, and SQL pool must carry warehouse, owner, cost_center, and env tags."),
    ("DWFO018", "warning", "WeeklyWarehouseRightsizingCadence", "Automated warehouse size and slot utilization right-sizing sweeps must run <= every 7 days."),
]
# Fix typo in DWFO04 -> DWFO004 cleanly before usage
RULE_CATALOG[3] = ("DWFO004", "error", "BigQuerySlotAutoscalingCapped", "BigQuery Enterprise slot reservations must enforce explicit max_slots caps and per-project quotas.")


def build_hardened_dw_policy() -> dict[str, Any]:
    """Return a compliant 2027 Snowflake + BigQuery + Databricks FinOps manifest."""
    return {
        "platform_name": "laabe-multi-cloud-dw-prod",
        "snowflake_auto_suspend_seconds": 45,
        "query_statement_timeout_seconds": 180,
        "bigquery_require_partition_filter": True,
        "bigquery_slot_reservation_capped": True,
        "databricks_autotermination_minutes": 10,
        "databricks_photon_and_spot_worker_policy": True,
        "delta_vacuum_retention_days": 7,
        "snowflake_time_travel_days": 3,
        "query_log_secret_pii_redaction": True,
        "block_unbounded_select_star": True,
        "hmac_chargeback_ledger_enabled": True,
        "snowflake_max_cluster_count": 3,
        "reserved_compute_coverage_pct": 74.0,
        "cold_storage_tiered_pct": 58.0,
        "partition_pruning_efficiency_pct": 91.5,
        "query_result_cache_hit_pct": 48.0,
        "tags": {
            "warehouse": "analytics-prod-wh",
            "owner": "data-platform-finops",
            "cost_center": "cc-3200-analytics",
            "env": "prod",
        },
        "rightsizing_sweep_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "DWFO001": lambda p: 0 < int(p.get("snowflake_auto_suspend_seconds", 999)) <= 60,
        "DWFO002": lambda p: 0 < int(p.get("query_statement_timeout_seconds", 9999)) <= 300,
        "DWFO003": lambda p: bool(p.get("bigquery_require_partition_filter")),
        "DWFO004": lambda p: bool(p.get("bigquery_slot_reservation_capped")),
        "DWFO005": lambda p: 0 < int(p.get("databricks_autotermination_minutes", 999)) <= 15,
        "DWFO006": lambda p: bool(p.get("databricks_photon_and_spot_worker_policy")),
        "DWFO007": lambda p: 1 <= int(p.get("delta_vacuum_retention_days", 999)) <= 7,
        "DWFO008": lambda p: 1 <= int(p.get("snowflake_time_travel_days", 999)) <= 7,
        "DWFO009": lambda p: bool(p.get("query_log_secret_pii_redaction")),
        "DWFO010": lambda p: bool(p.get("block_unbounded_select_star")),
        "DWFO011": lambda p: bool(p.get("hmac_chargeback_ledger_enabled")),
        "DWFO012": lambda p: 1 <= int(p.get("snowflake_max_cluster_count", 99)) <= 4,
        "DWFO013": lambda p: float(p.get("reserved_compute_coverage_pct", 0.0)) >= 65.0,
        "DWFO014": lambda p: float(p.get("cold_storage_tiered_pct", 0.0)) >= 45.0,
        "DWFO015": lambda p: float(p.get("partition_pruning_efficiency_pct", 0.0)) >= 85.0,
        "DWFO016": lambda p: float(p.get("query_result_cache_hit_pct", 0.0)) >= 35.0,
        "DWFO017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("warehouse", "owner", "cost_center", "env")
        ),
        "DWFO018": lambda p: 1 <= int(p.get("rightsizing_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_dw_finops_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit multi-cloud Data Warehouse FinOps manifest against all 18 DWFO rules."""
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


def export_dw_finops_sarif(policy: dict[str, Any], uri: str = "cloud-dw-finops-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_dw_finops_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-cloud-dw-finops-auditor",
                        "version": "2.52.0",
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
    "DWFO001": lambda p: p.__setitem__("snowflake_auto_suspend_seconds", 600),
    "DWFO002": lambda p: p.__setitem__("query_statement_timeout_seconds", 3600),
    "DWFO003": lambda p: p.__setitem__("bigquery_require_partition_filter", False),
    "DWFO004": lambda p: p.__setitem__("bigquery_slot_reservation_capped", False),
    "DWFO005": lambda p: p.__setitem__("databricks_autotermination_minutes", 120),
    "DWFO006": lambda p: p.__setitem__("databricks_photon_and_spot_worker_policy", False),
    "DWFO007": lambda p: p.__setitem__("delta_vacuum_retention_days", 90),
    "DWFO008": lambda p: p.__setitem__("snowflake_time_travel_days", 90),
    "DWFO009": lambda p: p.__setitem__("query_log_secret_pii_redaction", False),
    "DWFO010": lambda p: p.__setitem__("block_unbounded_select_star", False),
    "DWFO011": lambda p: p.__setitem__("hmac_chargeback_ledger_enabled", False),
    "DWFO012": lambda p: p.__setitem__("snowflake_max_cluster_count", 12),
    "DWFO013": lambda p: p.__setitem__("reserved_compute_coverage_pct", 22.0),
    "DWFO014": lambda p: p.__setitem__("cold_storage_tiered_pct", 10.0),
    "DWFO015": lambda p: p.__setitem__("partition_pruning_efficiency_pct", 41.0),
    "DWFO016": lambda p: p.__setitem__("query_result_cache_hit_pct", 8.0),
    "DWFO017": lambda p: p["tags"].pop("cost_center", None),
    "DWFO018": lambda p: p.__setitem__("rightsizing_sweep_days", 45),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened Cloud DW FinOps policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_dw_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
