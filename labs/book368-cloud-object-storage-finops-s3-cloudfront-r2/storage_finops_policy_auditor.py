#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 368 Companion Lab (Lab #137): Cloud Object Storage FinOps Policy Auditor
18 deterministic rules (STOR001..STOR018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_storage_finops_policy() -> Dict[str, Any]:
    return {
        "egress_and_cdn": {
            "zero_egress_r2_or_cdn_shield_enabled": True,
            "cloudfront_cache_hit_ratio_min": 0.90,
            "origin_shield_enabled": True,
            "public_s3_direct_egress_blocked": True,
            "signed_url_max_ttl_seconds": 900,
        },
        "lifecycle_and_tiering": {
            "abort_incomplete_multipart_days": 7,
            "noncurrent_version_expire_days": 30,
            "intelligent_tiering_or_gir_enabled": True,
            "small_object_compaction_min_kb": 128,
            "delete_marker_cleanup_enabled": True,
        },
        "request_and_security": {
            "s3_kms_bucket_key_enabled": True,
            "list_api_polling_blocked": True,
            "etag_conditional_get_enabled": True,
            "parquet_zstd_columnar_enabled": True,
        },
        "governance": {
            "storage_lens_telemetry_enabled": True,
            "bucket_chargeback_tags_complete": True,
            "egress_budget_circuit_breaker": True,
            "shadow_storage_regression_max_pct": 2.0,
        },
    }


def _get(d: Dict[str, Any], sec: str, key: str, default: Any = None) -> Any:
    s = d.get(sec)
    if not isinstance(s, dict):
        return default
    return s.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("STOR001", "error", "Route high-egress payloads via R2 zero-egress or CDN Origin Shield", lambda p: _get(p, "egress_and_cdn", "zero_egress_r2_or_cdn_shield_enabled") is True, "Avoid raw S3 internet egress ($0.09/GB) via R2 or CDN shield."),
    ("STOR002", "error", "Maintain CloudFront/CDN cache-hit ratio >= 0.90", lambda p: isinstance(_get(p, "egress_and_cdn", "cloudfront_cache_hit_ratio_min"), (int, float)) and _get(p, "egress_and_cdn", "cloudfront_cache_hit_ratio_min") >= 0.90, "Normalize query strings/headers and set immutable Cache-Control headers."),
    ("STOR003", "warning", "Enable CloudFront Origin Shield in origin region", lambda p: _get(p, "egress_and_cdn", "origin_shield_enabled") is True, "Collapse multi-POP cache misses into a single origin fetch."),
    ("STOR004", "error", "Block unproxied direct public S3 object downloads", lambda p: _get(p, "egress_and_cdn", "public_s3_direct_egress_blocked") is True, "Enforce OAC/Origin Access Control and block public bucket reads."),
    ("STOR005", "warning", "Bound presigned URL TTL <= 900 seconds", lambda p: isinstance(_get(p, "egress_and_cdn", "signed_url_max_ttl_seconds"), (int, float)) and 30 <= _get(p, "egress_and_cdn", "signed_url_max_ttl_seconds") <= 900, "Prevent hotlinking and leaked presigned URLs from draining egress budgets."),
    ("STOR006", "error", "Abort incomplete multipart uploads within <= 7 days", lambda p: isinstance(_get(p, "lifecycle_and_tiering", "abort_incomplete_multipart_days"), (int, float)) and 1 <= _get(p, "lifecycle_and_tiering", "abort_incomplete_multipart_days") <= 7, "Add AbortIncompleteMultipartUpload rule to purge invisible orphan parts."),
    ("STOR007", "warning", "Expire noncurrent object versions within <= 45 days", lambda p: isinstance(_get(p, "lifecycle_and_tiering", "noncurrent_version_expire_days"), (int, float)) and 7 <= _get(p, "lifecycle_and_tiering", "noncurrent_version_expire_days") <= 45, "Bound versioned bucket bloat with NoncurrentVersionExpiration."),
    ("STOR008", "error", "Enable Intelligent-Tiering or Glacier Instant Retrieval policy", lambda p: _get(p, "lifecycle_and_tiering", "intelligent_tiering_or_gir_enabled") is True, "Transition cold data automatically to reduce GB-month rate by 45%–68%."),
    ("STOR009", "warning", "Compact small objects (<128 KB) before Intelligent-Tiering", lambda p: isinstance(_get(p, "lifecycle_and_tiering", "small_object_compaction_min_kb"), (int, float)) and _get(p, "lifecycle_and_tiering", "small_object_compaction_min_kb") >= 128, "Avoid 128 KB minimum billable object size and monitoring fee traps."),
    ("STOR010", "warning", "Enable expired object delete-marker cleanup", lambda p: _get(p, "lifecycle_and_tiering", "delete_marker_cleanup_enabled") is True, "Purge orphaned delete markers that slow LIST and inflate API bills."),
    ("STOR011", "error", "Enable S3 Bucket Key for SSE-KMS to slash KMS API fees by 99%", lambda p: _get(p, "request_and_security", "s3_kms_bucket_key_enabled") is True, "Enable BucketKeyEnabled=True on all KMS-encrypted buckets."),
    ("STOR012", "error", "Prohibit S3 LIST polling loops in favor of S3 Inventory / EventBridge", lambda p: _get(p, "request_and_security", "list_api_polling_blocked") is True, "Replace ListObjectsV2 polling with S3 Inventory or event queues."),
    ("STOR013", "warning", "Use If-None-Match ETag conditional GETs for manifest polling", lambda p: _get(p, "request_and_security", "etag_conditional_get_enabled") is True, "Return 304 Not Modified without paying full payload egress."),
    ("STOR014", "warning", "Store analytical logs in Zstd-compressed Parquet (>= 64 MB row groups)", lambda p: _get(p, "request_and_security", "parquet_zstd_columnar_enabled") is True, "Reduce storage footprint and PUT request volume by 80%+."),
    ("STOR015", "warning", "Enable S3 Storage Lens / R2 Analytics prefix metrics", lambda p: _get(p, "governance", "storage_lens_telemetry_enabled") is True, "Track incomplete MPU bytes and cold prefixes per bucket."),
    ("STOR016", "error", "Enforce complete FinOps chargeback tags (team/env/cost_center)", lambda p: _get(p, "governance", "bucket_chargeback_tags_complete") is True, "Require FinOps attribution tags on every storage bucket."),
    ("STOR017", "error", "Enable automated egress & request spend circuit breaker", lambda p: _get(p, "governance", "egress_budget_circuit_breaker") is True, "Throttle or WAF-block runaway download loops before bill shock."),
    ("STOR018", "error", "Fail CI/CD when projected storage cost delta exceeds +2.0%", lambda p: isinstance(_get(p, "governance", "shadow_storage_regression_max_pct"), (int, float)) and _get(p, "governance", "shadow_storage_regression_max_pct") <= 2.0, "Gate Terraform/CloudFormation storage changes with cost regression checks."),
]


def audit_storage_finops_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(policy, dict):
        policy = {}
    findings: List[Dict[str, Any]] = []
    sarif_results: List[Dict[str, Any]] = []
    blocking_failed = False

    for rule_id, level, title, pred, rem in RULE_CATALOG:
        ok = False
        try:
            ok = bool(pred(policy))
        except Exception:
            ok = False
        if not ok:
            if level == "error":
                blocking_failed = True
            findings.append({"rule_id": rule_id, "level": level, "title": title, "remediation": rem})
            sarif_results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{title} — {rem}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "storage-finops-policy.json"}}}],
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
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "laabe-storage-finops-auditor",
                        "version": "2.37.0",
                        "rules": [{"id": r[0], "shortDescription": {"text": r[2]}} for r in RULE_CATALOG],
                    }
                },
                "results": sarif_results,
            }],
        },
    }
