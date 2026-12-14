#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 363 Companion Lab (Lab #134) — Cloud GPU & AI Inference FinOps Policy Auditor
18 deterministic FinOps & LLM serving governance rules (GPUF001-GPUF018) with OASIS SARIF 2.1.0 export.
Zero third-party dependencies. MIT License.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Callable, Dict, List


@dataclass(frozen=True)
class FinopsRule:
    rule_id: str
    severity: str
    category: str
    title: str
    remediation: str
    check: Callable[[Dict[str, Any]], bool]


def build_hardened_gpu_finops_policy() -> Dict[str, Any]:
    return {
        "engine": {
            "continuous_batching_enabled": True,
            "paged_attention_enabled": True,
            "kv_cache_quantization": "fp8",
            "weights_quantization": "int4_awq",
            "speculative_decoding_enabled": True,
            "speculative_acceptance_rate": 0.72,
            "safetensors_only": True,
            "model_weights_oci_digest_pinned": True,
        },
        "caching_and_routing": {
            "prefix_cache_enabled": True,
            "prefix_cache_hit_ratio": 0.62,
            "semantic_cache_enabled": True,
            "semantic_cache_tenant_scoped": True,
            "tiered_model_router_enabled": True,
            "frontier_escalation_cap_pct": 14.0,
        },
        "fleet_and_capacity": {
            "spot_gpu_pool_pct": 55.0,
            "graceful_drain_checkpoint_sec": 45,
            "scale_to_zero_idle_minutes": 5,
            "min_warm_replicas": 1,
            "mig_or_time_slicing_enabled": True,
            "egress_colocated_vpc": True,
        },
        "slo_and_governance": {
            "ttft_p95_ms": 210,
            "tpot_p95_ms": 22,
            "gpu_utilization_floor_pct": 74.0,
            "max_tokens_per_request_cap": 2048,
            "streaming_abort_on_disconnect": True,
            "tenant_token_quota_enforced": True,
            "hard_budget_circuit_breaker": True,
            "finops_chargeback_attribution_tags_complete": True,
            "shadow_cost_regression_gate_max_delta_pct": 1.5,
        },
    }


RULE_CATALOG: List[FinopsRule] = [
    FinopsRule(
        "GPUF001", "error", "serving_engine",
        "Continuous batching and PagedAttention must both be enabled",
        "Enable continuous batching and PagedAttention in vLLM/SGLang/TensorRT-LLM.",
        lambda p: bool(p["engine"].get("continuous_batching_enabled")) and bool(p["engine"].get("paged_attention_enabled")),
    ),
    FinopsRule(
        "GPUF002", "error", "memory_efficiency",
        "KV cache quantization must be fp8 or int8 to curb VRAM fragmentation",
        "Set engine.kv_cache_quantization to 'fp8' or 'int8'.",
        lambda p: p["engine"].get("kv_cache_quantization") in {"fp8", "int8"},
    ),
    FinopsRule(
        "GPUF003", "error", "quantization",
        "Serving weights must use FP8, INT4-AWQ, or INT4-GPTQ",
        "Quantize production serving weights to fp8, int4_awq, or int4_gptq.",
        lambda p: p["engine"].get("weights_quantization") in {"fp8", "int4_awq", "int4_gptq"},
    ),
    FinopsRule(
        "GPUF004", "warning", "caching",
        "Prefix caching must be enabled with hit ratio >= 0.45",
        "Stabilize system prompt ordering to achieve >= 45% prefix cache hit ratio.",
        lambda p: bool(p["caching_and_routing"].get("prefix_cache_enabled")) and float(p["caching_and_routing"].get("prefix_cache_hit_ratio", 0.0)) >= 0.45,
    ),
    FinopsRule(
        "GPUF005", "error", "caching",
        "Semantic cache must be enabled and strictly tenant-scoped",
        "Enable semantic caching with mandatory tenant_id partition keys.",
        lambda p: bool(p["caching_and_routing"].get("semantic_cache_enabled")) and bool(p["caching_and_routing"].get("semantic_cache_tenant_scoped")),
    ),
    FinopsRule(
        "GPUF006", "error", "routing",
        "Tiered model router required with frontier escalation <= 25%",
        "Route routine prompts to 8B/32B models and cap frontier escalation at 25%.",
        lambda p: bool(p["caching_and_routing"].get("tiered_model_router_enabled")) and float(p["caching_and_routing"].get("frontier_escalation_cap_pct", 100.0)) <= 25.0,
    ),
    FinopsRule(
        "GPUF007", "warning", "latency",
        "Speculative decoding must be enabled with acceptance rate >= 0.60",
        "Pair draft model or Medusa/EAGLE head achieving >= 0.60 acceptance rate.",
        lambda p: bool(p["engine"].get("speculative_decoding_enabled")) and float(p["engine"].get("speculative_acceptance_rate", 0.0)) >= 0.60,
    ),
    FinopsRule(
        "GPUF008", "warning", "compute_arbitrage",
        "Spot GPU pool >= 40% with graceful drain checkpoint <= 90s",
        "Configure stateless inference workers for >= 40% Spot GPUs and <= 90s drain.",
        lambda p: float(p["fleet_and_capacity"].get("spot_gpu_pool_pct", 0.0)) >= 40.0 and int(p["fleet_and_capacity"].get("graceful_drain_checkpoint_sec", 999)) <= 90,
    ),
    FinopsRule(
        "GPUF009", "warning", "autoscaling",
        "Idle scale-to-zero <= 10 min and min warm replicas <= 2",
        "Downscale idle dev/burst GPU pools within 10 minutes and cap warm floor at 2.",
        lambda p: int(p["fleet_and_capacity"].get("scale_to_zero_idle_minutes", 999)) <= 10 and int(p["fleet_and_capacity"].get("min_warm_replicas", 99)) <= 2,
    ),
    FinopsRule(
        "GPUF010", "warning", "gpu_packing",
        "NVIDIA MIG or GPU time-slicing must be enabled for small models",
        "Partition 80GB GPUs via MIG (e.g. 2g.20gb/3g.40gb) for embeddings and 8B models.",
        lambda p: bool(p["fleet_and_capacity"].get("mig_or_time_slicing_enabled")),
    ),
    FinopsRule(
        "GPUF011", "error", "slo",
        "p95 TTFT <= 350ms and p95 TPOT <= 35ms",
        "Tune tensor parallelism and batch token caps to hold TTFT <= 350ms and TPOT <= 35ms.",
        lambda p: int(p["slo_and_governance"].get("ttft_p95_ms", 9999)) <= 350 and int(p["slo_and_governance"].get("tpot_p95_ms", 9999)) <= 35,
    ),
    FinopsRule(
        "GPUF012", "warning", "utilization",
        "GPU compute/memory-bandwidth utilization floor must be >= 65%",
        "Consolidate underutilized endpoints until GPU utilization >= 65%.",
        lambda p: float(p["slo_and_governance"].get("gpu_utilization_floor_pct", 0.0)) >= 65.0,
    ),
    FinopsRule(
        "GPUF013", "error", "token_budget",
        "Max tokens per request <= 4096 and abort stream on client disconnect",
        "Cap output generation length and cancel GPU KV slots immediately on HTTP disconnect.",
        lambda p: int(p["slo_and_governance"].get("max_tokens_per_request_cap", 99999)) <= 4096 and bool(p["slo_and_governance"].get("streaming_abort_on_disconnect")),
    ),
    FinopsRule(
        "GPUF014", "error", "egress_finops",
        "Model weight artifacts must reside in colocated VPC object storage",
        "Mirror HuggingFace/registry weights to regional S3/GCS/R2 in the same VPC.",
        lambda p: bool(p["fleet_and_capacity"].get("egress_colocated_vpc")),
    ),
    FinopsRule(
        "GPUF015", "error", "supply_chain",
        "Serve only SafeTensors weights from OCI digest-pinned artifacts",
        "Block pickle .bin/.pt weights and require immutable sha256 OCI digests.",
        lambda p: bool(p["engine"].get("safetensors_only")) and bool(p["engine"].get("model_weights_oci_digest_pinned")),
    ),
    FinopsRule(
        "GPUF016", "error", "cost_guardrails",
        "Per-tenant token quotas and hard budget circuit breakers must be active",
        "Enforce rate-limited token buckets and automatic hard budget stop-loss breakers.",
        lambda p: bool(p["slo_and_governance"].get("tenant_token_quota_enforced")) and bool(p["slo_and_governance"].get("hard_budget_circuit_breaker")),
    ),
    FinopsRule(
        "GPUF017", "warning", "attribution",
        "Chargeback attribution tags (tenant, feature, model, tier) must be complete",
        "Emit structured OpenCost/FOCUS tags on every inference span.",
        lambda p: bool(p["slo_and_governance"].get("finops_chargeback_attribution_tags_complete")),
    ),
    FinopsRule(
        "GPUF018", "error", "release_gate",
        "Shadow cost regression delta must not exceed +3.0%",
        "Block deployment if shadow replay cost per 1M tokens rises > 3.0%.",
        lambda p: float(p["slo_and_governance"].get("shadow_cost_regression_gate_max_delta_pct", 99.0)) <= 3.0,
    ),
]


def audit_gpu_finops_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    p = deepcopy(policy)
    findings: List[Dict[str, Any]] = []
    sarif_results: List[Dict[str, Any]] = []

    for rule in RULE_CATALOG:
        ok = False
        try:
            ok = bool(rule.check(p))
        except (KeyError, TypeError, ValueError):
            ok = False
        if not ok:
            findings.append({
                "rule_id": rule.rule_id,
                "severity": rule.severity,
                "category": rule.category,
                "title": rule.title,
                "remediation": rule.remediation,
            })
            sarif_results.append({
                "ruleId": rule.rule_id,
                "level": rule.severity,
                "message": {"text": f"{rule.title}. Remediation: {rule.remediation}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "gpu-finops-policy.json"},
                        "region": {"startLine": 1},
                    }
                }],
            })

    total = len(RULE_CATALOG)
    failed = len(findings)
    passed_count = total - failed
    score = round((passed_count / total) * 100)
    has_errors = any(f["severity"] == "error" for f in findings)

    return {
        "passed": failed == 0,
        "blocking_failed": has_errors,
        "finops_score": score,
        "total_rules": total,
        "passed_rules": passed_count,
        "failed_rules": failed,
        "findings": findings,
        "sarif": {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "LaabeGpuFinopsAuditor",
                        "version": "2027.1.0",
                        "rules": [
                            {
                                "id": r.rule_id,
                                "name": r.category,
                                "shortDescription": {"text": r.title},
                            }
                            for r in RULE_CATALOG
                        ],
                    }
                },
                "results": sarif_results,
            }],
        },
    }
