#!/usr/bin/env python3
"""Enterprise AI FinOps & GPU Chargeback 18-rule static auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("FINOPS001", "error", "TokenAndGpuTelemetryAttribution", "Every inference request and GPU pod must emit tenant, model, workload, and cost_center attribution."),
    ("FINOPS002", "error", "IntegerMicroCentChargebackMath", "All GPU-second and token chargeback postings must use integer micro-cents with zero IEEE-754 float drift."),
    ("FINOPS003", "error", "GpuIdleZombieReclaimGuard", "Idle GPU pods exceeding <= 15 minutes without active inference batches must trigger automated scale-down."),
    ("FINOPS004", "error", "PerTenantTokenQuotaBreaker", "Hard daily and monthly token/GPU spend caps must enforce automated circuit breakers per tenant."),
    ("FINOPS005", "error", "PromptCacheHitFloorEnforcement", "Eligible system-prompt and RAG prefix workloads must maintain >= 60% KV/prompt cache hit efficiency."),
    ("FINOPS006", "error", "ModelTierRoutingPolicy", "Low-complexity workloads must route to compact quantized models rather than flagship inference tiers."),
    ("FINOPS007", "error", "ImmutableChargebackDoubleEntry", "Department chargeback postings must balance sum(debits) == sum(credits) in append-only ledgers."),
    ("FINOPS008", "error", "ReservedCapacityBaselineFloor", "Steady-state baseline GPU inference capacity must be >= 70% covered by reserved or committed capacity."),
    ("FINOPS009", "error", "BoundedContinuousBatchingSlo", "Continuous batching queue depth and utilization limits must prevent tail TPOT latency SLO breaches."),
    ("FINOPS010", "error", "ZeroSecretsInFinOpsExports", "Chargeback exports, BI feeds, and telemetry logs must redact API keys, billing secrets, and DSNs."),
    ("FINOPS011", "error", "VendorInvoiceToLedgerReconcile", "Cloud GPU vendor invoices must reconcile weekly against internal chargeback ledgers within <= 0.5% variance."),
    ("FINOPS012", "error", "ShadowCostSimulationBeforeRollout", "New foundation model rollouts or GPU cluster changes must pass >= 7-day shadow unit-cost simulation."),
    ("FINOPS013", "warning", "BoardAiGrossMarginFloor", "Enterprise AI SKU pricing must sustain >= 65% gross margin after GPU, token, and vector-DB COGS."),
    ("FINOPS014", "warning", "GpuTensorUtilizationFloor", "Aggregate inference fleet GPU SM/tensor utilization must stay >= 68% across active nodes."),
    ("FINOPS015", "warning", "ProactiveBudgetAnomalyAlerts", "Department owners must receive automated alerts at 75% and 90% of monthly AI compute budgets."),
    ("FINOPS016", "warning", "QuantizationAndSpeculativeDecode", "High-volume latency-bound endpoints should enable FP8/INT8 quantization or speculative decoding."),
    ("FINOPS017", "warning", "MandatoryBoardFinOpsTags", "Every AI inference SKU must carry service, owner, cost_center, and env tags."),
    ("FINOPS018", "warning", "WeeklyGpuRightSizingCadence", "GPU instance-family and MIG slice efficiency must be audited at least every 7 days."),
]


def build_hardened_finops_policy() -> dict[str, Any]:
    """Return a compliant 2027 Enterprise AI FinOps & GPU Chargeback manifest."""
    return {
        "platform_name": "laabe-enterprise-ai-finops-prod",
        "token_gpu_attribution_enabled": True,
        "integer_micro_cent_math_only": True,
        "gpu_idle_reclaim_minutes": 10,
        "per_tenant_spend_breaker_enabled": True,
        "prompt_cache_hit_pct": 72.0,
        "tiered_model_routing_enabled": True,
        "double_entry_chargeback_ledger": True,
        "reserved_gpu_coverage_pct": 78.0,
        "continuous_batching_slo_guarded": True,
        "secret_redaction_in_exports": True,
        "vendor_invoice_reconcile_variance_pct": 0.18,
        "shadow_cost_simulation_days": 14,
        "board_ai_gross_margin_pct": 71.5,
        "fleet_gpu_utilization_pct": 76.0,
        "budget_alert_thresholds_pct": [75, 90],
        "quantization_or_spec_decode_enabled": True,
        "tags": {
            "service": "ai-gpu-chargeback",
            "owner": "finops-platform",
            "cost_center": "cc-4190",
            "env": "prod",
        },
        "gpu_rightsizing_audit_days": 7,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "FINOPS001": lambda p: bool(p.get("token_gpu_attribution_enabled")),
        "FINOPS002": lambda p: bool(p.get("integer_micro_cent_math_only")),
        "FINOPS003": lambda p: 1 <= int(p.get("gpu_idle_reclaim_minutes", 999)) <= 15,
        "FINOPS004": lambda p: bool(p.get("per_tenant_spend_breaker_enabled")),
        "FINOPS005": lambda p: float(p.get("prompt_cache_hit_pct", 0.0)) >= 60.0,
        "FINOPS006": lambda p: bool(p.get("tiered_model_routing_enabled")),
        "FINOPS007": lambda p: bool(p.get("double_entry_chargeback_ledger")),
        "FINOPS008": lambda p: float(p.get("reserved_gpu_coverage_pct", 0.0)) >= 70.0,
        "FINOPS009": lambda p: bool(p.get("continuous_batching_slo_guarded")),
        "FINOPS010": lambda p: bool(p.get("secret_redaction_in_exports")),
        "FINOPS011": lambda p: 0.0 <= float(p.get("vendor_invoice_reconcile_variance_pct", 99.0)) <= 0.5,
        "FINOPS012": lambda p: int(p.get("shadow_cost_simulation_days", 0)) >= 7,
        "FINOPS013": lambda p: float(p.get("board_ai_gross_margin_pct", 0.0)) >= 65.0,
        "FINOPS014": lambda p: float(p.get("fleet_gpu_utilization_pct", 0.0)) >= 68.0,
        "FINOPS015": lambda p: set(p.get("budget_alert_thresholds_pct", [])) >= {75, 90},
        "FINOPS016": lambda p: bool(p.get("quantization_or_spec_decode_enabled")),
        "FINOPS017": lambda p: all(bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")),
        "FINOPS018": lambda p: 1 <= int(p.get("gpu_rightsizing_audit_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_finops_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Enterprise AI FinOps manifest against all 18 FINOPS rules."""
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


def export_finops_sarif(policy: dict[str, Any], uri: str = "ai-finops-chargeback-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_finops_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-ai-finops-auditor",
                        "version": "2.50.0",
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
    "FINOPS001": lambda p: p.__setitem__("token_gpu_attribution_enabled", False),
    "FINOPS002": lambda p: p.__setitem__("integer_micro_cent_math_only", False),
    "FINOPS003": lambda p: p.__setitem__("gpu_idle_reclaim_minutes", 120),
    "FINOPS004": lambda p: p.__setitem__("per_tenant_spend_breaker_enabled", False),
    "FINOPS005": lambda p: p.__setitem__("prompt_cache_hit_pct", 22.0),
    "FINOPS006": lambda p: p.__setitem__("tiered_model_routing_enabled", False),
    "FINOPS007": lambda p: p.__setitem__("double_entry_chargeback_ledger", False),
    "FINOPS008": lambda p: p.__setitem__("reserved_gpu_coverage_pct", 35.0),
    "FINOPS009": lambda p: p.__setitem__("continuous_batching_slo_guarded", False),
    "FINOPS010": lambda p: p.__setitem__("secret_redaction_in_exports", False),
    "FINOPS011": lambda p: p.__setitem__("vendor_invoice_reconcile_variance_pct", 4.2),
    "FINOPS012": lambda p: p.__setitem__("shadow_cost_simulation_days", 0),
    "FINOPS013": lambda p: p.__setitem__("board_ai_gross_margin_pct", 44.0),
    "FINOPS014": lambda p: p.__setitem__("fleet_gpu_utilization_pct", 38.0),
    "FINOPS015": lambda p: p.__setitem__("budget_alert_thresholds_pct", []),
    "FINOPS016": lambda p: p.__setitem__("quantization_or_spec_decode_enabled", False),
    "FINOPS017": lambda p: p["tags"].pop("cost_center", None),
    "FINOPS018": lambda p: p.__setitem__("gpu_rightsizing_audit_days", 45),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened AI FinOps policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_finops_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
