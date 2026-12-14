#!/usr/bin/env python3
"""Production LLM Serving Architecture 18-rule static auditor + SARIF 2.1.0 exporter."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("LLMS001", "error", "PagedAttentionKvCacheEnabled", "LLM serving engines must enable PagedAttention block allocation to prevent KV fragmentation."),
    ("LLMS002", "error", "ContinuousBatchingEnabled", "Inference servers must use iteration-level continuous batching instead of static request batching."),
    ("LLMS003", "error", "PrefixCachingEnabled", "Repeated system-prompt prefixes must be cached in KV memory to slash prefill latency."),
    ("LLMS004", "error", "TtftP99SlaCeiling", "Production interactive Tier-0 routes must enforce TTFT p99 SLA target <= 450 ms."),
    ("LLMS005", "error", "TpotP99SlaCeiling", "Streaming decode time-per-output-token (TPOT p99) must stay <= 35 ms."),
    ("LLMS006", "error", "Tier0WarmPoolNoScaleToZero", "Tier-0 production LLM deployments must retain >= 2 pre-warmed GPU replicas (no scale-to-zero)."),
    ("LLMS007", "error", "GracefulInflightDrainTimeout", "GPU autoscaler scale-in must drain active streaming SSE/gRPC sessions for >= 60 seconds."),
    ("LLMS008", "error", "KvCacheUtilizationWatermark", "KV-cache memory utilization ceiling must be capped <= 88% to leave OOM headroom."),
    ("LLMS009", "error", "ChunkedPrefillEnabled", "Long-context prompts must use chunked prefill so large prompts do not stall active decode batches."),
    ("LLMS010", "error", "AdmissionQueueBackpressureGuard", "Bounded waiting queue + HTTP 429 shedding must reject overload before TTFT SLA collapse."),
    ("LLMS011", "error", "WeightsDigestVerification", "Model safetensors weights and tokenizer configs must be pinned and verified by SHA-256 digest."),
    ("LLMS012", "error", "ZeroPlaintextApiKeysInPodEnv", "Inference pods must mount API/model-registry tokens via sealed secrets rather than raw env literals."),
    ("LLMS013", "warning", "PrefillDecodeDisaggregation", "High-concurrency long-prompt clusters should disaggregate prefill and decode GPU pools."),
    ("LLMS014", "warning", "SpeculativeOrFp8Quantization", "High-throughput 70B+ endpoints should enable FP8 KV/weight quantization or speculative decoding."),
    ("LLMS015", "warning", "QueueAndKvDualScaleTrigger", "GPU HPA/KEDA must scale on both pending queue depth and KV-cache block pressure."),
    ("LLMS016", "warning", "MultiAzGpuCapacityFallback", "Cluster autoscaler must configure fallback GPU SKUs across >= 2 availability zones."),
    ("LLMS017", "warning", "MandatoryFinOpsGpuTags", "Every GPU node pool and inference service must carry service, owner, cost_center, and env tags."),
    ("LLMS018", "warning", "WeeklyTtftLoadReplayAudit", "Synthetic TTFT p99 + GPU saturation load-replay benchmarks must run every <= 7 days."),
]


def build_hardened_llm_serving_policy() -> dict[str, Any]:
    """Return a compliant 2027 Production LLM Serving Architecture manifest."""
    return {
        "deployment": "tier0-assistant-70b-vllm",
        "paged_attention_enabled": True,
        "continuous_batching_enabled": True,
        "prefix_caching_enabled": True,
        "ttft_p99_target_ms": 380,
        "tpot_p99_target_ms": 24,
        "min_warm_gpu_replicas": 4,
        "graceful_drain_seconds": 90,
        "kv_cache_max_utilization_pct": 85.0,
        "chunked_prefill_enabled": True,
        "admission_queue_max_depth": 64,
        "weights_sha256_pinned": True,
        "sealed_secret_broker_enabled": True,
        "prefill_decode_disaggregated": True,
        "fp8_or_speculative_enabled": True,
        "dual_kv_queue_autoscale": True,
        "multi_az_gpu_zones": 3,
        "tags": {
            "service": "llm-serving-gateway",
            "owner": "ml-inference-sre",
            "cost_center": "cc-4120",
            "env": "prod",
        },
        "ttft_benchmark_interval_days": 7,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "LLMS001": lambda p: bool(p.get("paged_attention_enabled")),
        "LLMS002": lambda p: bool(p.get("continuous_batching_enabled")),
        "LLMS003": lambda p: bool(p.get("prefix_caching_enabled")),
        "LLMS004": lambda p: 50 <= int(p.get("ttft_p99_target_ms", 9999)) <= 450,
        "LLMS005": lambda p: 5 <= int(p.get("tpot_p99_target_ms", 9999)) <= 35,
        "LLMS006": lambda p: int(p.get("min_warm_gpu_replicas", 0)) >= 2,
        "LLMS007": lambda p: int(p.get("graceful_drain_seconds", 0)) >= 60,
        "LLMS008": lambda p: 50.0 <= float(p.get("kv_cache_max_utilization_pct", 99.0)) <= 88.0,
        "LLMS009": lambda p: bool(p.get("chunked_prefill_enabled")),
        "LLMS010": lambda p: 1 <= int(p.get("admission_queue_max_depth", 0)) <= 256,
        "LLMS011": lambda p: bool(p.get("weights_sha256_pinned")),
        "LLMS012": lambda p: bool(p.get("sealed_secret_broker_enabled")),
        "LLMS013": lambda p: bool(p.get("prefill_decode_disaggregated")),
        "LLMS014": lambda p: bool(p.get("fp8_or_speculative_enabled")),
        "LLMS015": lambda p: bool(p.get("dual_kv_queue_autoscale")),
        "LLMS016": lambda p: int(p.get("multi_az_gpu_zones", 1)) >= 2,
        "LLMS017": lambda p: all(bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")),
        "LLMS018": lambda p: 1 <= int(p.get("ttft_benchmark_interval_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_llm_serving_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit LLM serving manifest against all 18 LLMS rules and return deterministic score."""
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


def export_llm_serving_sarif(policy: dict[str, Any], uri: str = "llm-serving-manifest.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    audit = audit_llm_serving_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-llm-serving-ttft-auditor",
                        "version": "2.48.0",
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
    "LLMS001": lambda p: p.__setitem__("paged_attention_enabled", False),
    "LLMS002": lambda p: p.__setitem__("continuous_batching_enabled", False),
    "LLMS003": lambda p: p.__setitem__("prefix_caching_enabled", False),
    "LLMS004": lambda p: p.__setitem__("ttft_p99_target_ms", 1400),
    "LLMS005": lambda p: p.__setitem__("tpot_p99_target_ms", 95),
    "LLMS006": lambda p: p.__setitem__("min_warm_gpu_replicas", 0),
    "LLMS007": lambda p: p.__setitem__("graceful_drain_seconds", 5),
    "LLMS008": lambda p: p.__setitem__("kv_cache_max_utilization_pct", 98.5),
    "LLMS009": lambda p: p.__setitem__("chunked_prefill_enabled", False),
    "LLMS010": lambda p: p.__setitem__("admission_queue_max_depth", 5000),
    "LLMS011": lambda p: p.__setitem__("weights_sha256_pinned", False),
    "LLMS012": lambda p: p.__setitem__("sealed_secret_broker_enabled", False),
    "LLMS013": lambda p: p.__setitem__("prefill_decode_disaggregated", False),
    "LLMS014": lambda p: p.__setitem__("fp8_or_speculative_enabled", False),
    "LLMS015": lambda p: p.__setitem__("dual_kv_queue_autoscale", False),
    "LLMS016": lambda p: p.__setitem__("multi_az_gpu_zones", 1),
    "LLMS017": lambda p: p["tags"].pop("cost_center", None),
    "LLMS018": lambda p: p.__setitem__("ttft_benchmark_interval_days", 60),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened LLM serving policy and inject a single deterministic violation."""
    p = deepcopy(build_hardened_llm_serving_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
