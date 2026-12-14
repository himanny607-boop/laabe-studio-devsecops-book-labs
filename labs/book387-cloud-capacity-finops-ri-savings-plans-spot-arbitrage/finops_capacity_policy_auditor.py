#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 387 Companion Lab (Lab #146): Cloud Capacity FinOps Policy Auditor
18 deterministic rules (FINCAP001..FINCAP018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_capacity_finops_policy() -> Dict[str, Any]:
    """Return a baseline 2027 production Cloud Capacity FinOps policy passing all 18 rules."""
    return {
        "commitment_portfolio": {
            "compute_sp_coverage_pct": 68.0,
            "convertible_ri_cap_pct": 25.0,
            "commitment_utilization_floor_pct": 94.0,
            "max_three_year_lockin_pct": 20.0,
            "unused_ri_alert_hours": 24,
            "sp_hourly_commitment_headroom_pct": 12.0,
        },
        "spot_arbitrage": {
            "multi_az_pool_diversity_min": 4,
            "spot_to_ondemand_fallback_enabled": True,
            "rebalance_recommendation_drain_enabled": True,
            "stateful_workload_spot_blocked": True,
            "max_spot_cluster_share_pct": 65.0,
            "spot_savings_floor_pct": 55.0,
        },
        "waste_and_governance": {
            "unattached_ebs_ttl_hours": 48,
            "idle_gpu_scale_to_zero_minutes": 15,
            "mandatory_cost_allocation_tags": True,
            "anomaly_daily_burn_spike_pct": 18.0,
            "rightsizing_p95_cpu_target_pct": 65.0,
            "chargeback_showback_weekly_enabled": True,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("FINCAP001", "error", "Maintain Compute Savings Plans coverage between 50% and 85% of steady baseline",
     lambda p: isinstance(_get(p, "commitment_portfolio", "compute_sp_coverage_pct"), (int, float)) and 50.0 <= _get(p, "commitment_portfolio", "compute_sp_coverage_pct") <= 85.0,
     "Keep Compute Savings Plans within 50%-85% of steady-state compute baseline."),
    ("FINCAP002", "warning", "Cap Convertible/Standard RI concentration <= 35% to preserve architecture agility",
     lambda p: isinstance(_get(p, "commitment_portfolio", "convertible_ri_cap_pct"), (int, float)) and 0.0 <= _get(p, "commitment_portfolio", "convertible_ri_cap_pct") <= 35.0,
     "Limit rigid instance-family RI commitments to <= 35% of total committed spend."),
    ("FINCAP003", "error", "Enforce minimum RI/Savings-Plan utilization >= 90% before purchasing new commitments",
     lambda p: isinstance(_get(p, "commitment_portfolio", "commitment_utilization_floor_pct"), (int, float)) and 90.0 <= _get(p, "commitment_portfolio", "commitment_utilization_floor_pct") <= 100.0,
     "Block incremental commitment purchases whenever utilization drops below 90%."),
    ("FINCAP004", "error", "Cap 3-year all-upfront lock-in <= 30% of committed compute portfolio",
     lambda p: isinstance(_get(p, "commitment_portfolio", "max_three_year_lockin_pct"), (int, float)) and 0.0 <= _get(p, "commitment_portfolio", "max_three_year_lockin_pct") <= 30.0,
     "Restrict 3-year commitments to core immutable workloads (<= 30% of portfolio)."),
    ("FINCAP005", "warning", "Trigger unused RI/SP waste alerts within <= 48 hours",
     lambda p: isinstance(_get(p, "commitment_portfolio", "unused_ri_alert_hours"), int) and 1 <= _get(p, "commitment_portfolio", "unused_ri_alert_hours") <= 48,
     "Configure automated CUR/FOCUS utilization alerts within 48 hours of under-use."),
    ("FINCAP006", "warning", "Maintain 5%-20% On-Demand/Spot headroom above hourly SP commitment",
     lambda p: isinstance(_get(p, "commitment_portfolio", "sp_hourly_commitment_headroom_pct"), (int, float)) and 5.0 <= _get(p, "commitment_portfolio", "sp_hourly_commitment_headroom_pct") <= 20.0,
     "Preserve 5%-20% elastic headroom above hourly Savings Plan floors to prevent stranded spend."),
    ("FINCAP007", "error", "Diversify Spot capacity across >= 3 instance families/AZ pools",
     lambda p: isinstance(_get(p, "spot_arbitrage", "multi_az_pool_diversity_min"), int) and _get(p, "spot_arbitrage", "multi_az_pool_diversity_min") >= 3,
     "Require price-capacity-optimized allocation across >= 3 AZ and instance-family pools."),
    ("FINCAP008", "error", "Enable automated Spot-to-On-Demand fallback for burst capacity continuity",
     lambda p: _get(p, "spot_arbitrage", "spot_to_ondemand_fallback_enabled") is True,
     "Configure ASG/Karpenter fallback to On-Demand when Spot pools dry up."),
    ("FINCAP009", "error", "Enable proactive rebalance-recommendation graceful pod draining",
     lambda p: _get(p, "spot_arbitrage", "rebalance_recommendation_drain_enabled") is True,
     "Cordon and drain nodes immediately upon cloud Spot rebalance signals before 2-min termination."),
    ("FINCAP010", "error", "Block single-replica stateful databases from running on Spot instances",
     lambda p: _get(p, "spot_arbitrage", "stateful_workload_spot_blocked") is True,
     "Enforce admission policy forbidding Spot scheduling on stateful DB primaries."),
    ("FINCAP011", "warning", "Cap Spot fleet share <= 75% on latency-critical Tier-0 production services",
     lambda p: isinstance(_get(p, "spot_arbitrage", "max_spot_cluster_share_pct"), (int, float)) and 10.0 <= _get(p, "spot_arbitrage", "max_spot_cluster_share_pct") <= 75.0,
     "Blend Spot (<= 75%) with Savings-Plan-backed On-Demand baseline for SLA stability."),
    ("FINCAP012", "warning", "Verify realized Spot discount >= 45% vs On-Demand list rates",
     lambda p: isinstance(_get(p, "spot_arbitrage", "spot_savings_floor_pct"), (int, float)) and 45.0 <= _get(p, "spot_arbitrage", "spot_savings_floor_pct") <= 90.0,
     "Evict Spot instance types whose effective discount narrows below 45%."),
    ("FINCAP013", "error", "Reclaim unattached EBS/persistent volumes within <= 72 hours",
     lambda p: isinstance(_get(p, "waste_and_governance", "unattached_ebs_ttl_hours"), int) and 1 <= _get(p, "waste_and_governance", "unattached_ebs_ttl_hours") <= 72,
     "Snapshot and purge unattached block volumes older than 72 hours automatically."),
    ("FINCAP014", "error", "Scale idle GPU inference/dev nodes to zero within <= 30 minutes",
     lambda p: isinstance(_get(p, "waste_and_governance", "idle_gpu_scale_to_zero_minutes"), int) and 1 <= _get(p, "waste_and_governance", "idle_gpu_scale_to_zero_minutes") <= 30,
     "Enforce <= 30-minute idle scale-to-zero timers on non-prod and burst GPU pools."),
    ("FINCAP015", "error", "Require mandatory owner, env, and cost_center tags on all provisioned resources",
     lambda p: _get(p, "waste_and_governance", "mandatory_cost_allocation_tags") is True,
     "Reject untagged compute, storage, and GPU resources at IaC/admission gates."),
    ("FINCAP016", "error", "Bound daily burn-rate anomaly alert threshold <= 25% above rolling baseline",
     lambda p: isinstance(_get(p, "waste_and_governance", "anomaly_daily_burn_spike_pct"), (int, float)) and 5.0 <= _get(p, "waste_and_governance", "anomaly_daily_burn_spike_pct") <= 25.0,
     "Trigger real-time FinOps anomaly containment when daily spend spikes > 25%."),
    ("FINCAP017", "warning", "Target rightsizing p95 CPU/memory utilization between 50% and 80%",
     lambda p: isinstance(_get(p, "waste_and_governance", "rightsizing_p95_cpu_target_pct"), (int, float)) and 50.0 <= _get(p, "waste_and_governance", "rightsizing_p95_cpu_target_pct") <= 80.0,
     "Downsize over-provisioned instances when p95 utilization stays below 50%."),
    ("FINCAP018", "warning", "Publish weekly automated team showback/chargeback unit-economics reports",
     lambda p: _get(p, "waste_and_governance", "chargeback_showback_weekly_enabled") is True,
     "Deliver weekly unit-cost scorecards to engineering squad owners."),
]


def audit_capacity_finops_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Audit capacity FinOps policy against all 18 rules and emit OASIS SARIF 2.1.0."""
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
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "capacity-finops-policy.json"}}}],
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
                            "name": "Laabe Cloud Capacity FinOps Auditor",
                            "version": "2.42.0",
                            "rules": [
                                {"id": r[0], "shortDescription": {"text": r[2]}}
                                for r in RULE_CATALOG
                            ],
                        }
                    },
                    "results": sarif_results,
                }
            ],
        },
    }
