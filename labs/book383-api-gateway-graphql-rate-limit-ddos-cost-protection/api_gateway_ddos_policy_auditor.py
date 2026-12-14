#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 383 Companion Lab (Lab #144): API Gateway, GraphQL & Rate-Limit DDoS Cost Protection Auditor
18 deterministic rules (APIGW001..APIGW018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_api_gateway_policy() -> Dict[str, Any]:
    return {
        "graphql_protection": {
            "max_query_depth": 7,
            "max_query_complexity": 250,
            "max_batch_aliases": 8,
            "introspection_disabled_in_prod": True,
            "persisted_queries_required": True,
            "field_level_authz_enforced": True,
        },
        "rate_limiting": {
            "token_bucket_enabled": True,
            "per_tenant_rps_limit": 200,
            "burst_capacity_multiplier": 2.0,
            "http_429_retry_after_enabled": True,
            "max_request_body_kb": 512,
        },
        "ddos_and_dow_finops": {
            "waf_bot_challenge_enabled": True,
            "daily_egress_spend_cap_usd": 500.0,
            "origin_shield_cache_enabled": True,
            "upstream_timeout_ms": 4000,
            "circuit_breaker_error_pct": 25.0,
        },
        "edge_security": {
            "mtls_or_jwt_edge_auth": True,
            "rate_limit_telemetry_alert_pct": 80.0,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("APIGW001", "error", "Enforce GraphQL max_query_depth <= 10 to prevent recursive exhaustion", lambda p: isinstance(_get(p, "graphql_protection", "max_query_depth"), int) and 1 <= _get(p, "graphql_protection", "max_query_depth") <= 10, "Cap GraphQL AST nesting depth at <= 10 levels."),
    ("APIGW002", "error", "Bound GraphQL query complexity score <= 500 per request", lambda p: isinstance(_get(p, "graphql_protection", "max_query_complexity"), (int, float)) and 10 <= _get(p, "graphql_protection", "max_query_complexity") <= 500, "Enforce weighted resolver complexity budgets <= 500."),
    ("APIGW003", "error", "Cap GraphQL alias and batch multipliers <= 10 per HTTP call", lambda p: isinstance(_get(p, "graphql_protection", "max_batch_aliases"), int) and 1 <= _get(p, "graphql_protection", "max_batch_aliases") <= 10, "Reject batched or aliased queries exceeding 10 operations."),
    ("APIGW004", "error", "Disable GraphQL introspection in production edge gateways", lambda p: _get(p, "graphql_protection", "introspection_disabled_in_prod") is True, "Block __schema and __type introspection queries in production."),
    ("APIGW005", "warning", "Require Automatic Persisted Queries (APQ) / safelist hashes at edge", lambda p: _get(p, "graphql_protection", "persisted_queries_required") is True, "Allow only SHA-256 registered GraphQL operations in production."),
    ("APIGW006", "error", "Enforce field-level authorization and tenant ID binding on resolvers", lambda p: _get(p, "graphql_protection", "field_level_authz_enforced") is True, "Verify object/field-level RBAC before invoking downstream resolvers."),
    ("APIGW007", "error", "Enable distributed token-bucket rate limiting at the API gateway", lambda p: _get(p, "rate_limiting", "token_bucket_enabled") is True, "Enforce distributed Redis/edge token-bucket throttling on all public routes."),
    ("APIGW008", "error", "Bound per-tenant RPS limit <= 1000 to isolate noisy neighbors", lambda p: isinstance(_get(p, "rate_limiting", "per_tenant_rps_limit"), (int, float)) and 1 <= _get(p, "rate_limiting", "per_tenant_rps_limit") <= 1000, "Configure strict per-tenant requests-per-second quotas <= 1000."),
    ("APIGW009", "warning", "Bound token-bucket burst multiplier <= 3.0x steady rate", lambda p: isinstance(_get(p, "rate_limiting", "burst_capacity_multiplier"), (int, float)) and 1.0 <= _get(p, "rate_limiting", "burst_capacity_multiplier") <= 3.0, "Keep burst bucket size within 1.0x-3.0x sustained RPS."),
    ("APIGW010", "warning", "Emit standard HTTP 429 with Retry-After headers when throttled", lambda p: _get(p, "rate_limiting", "http_429_retry_after_enabled") is True, "Return HTTP 429 + Retry-After + X-RateLimit-Remaining deterministically."),
    ("APIGW011", "error", "Cap incoming API request payload size <= 2048 KB at gateway", lambda p: isinstance(_get(p, "rate_limiting", "max_request_body_kb"), (int, float)) and 1 <= _get(p, "rate_limiting", "max_request_body_kb") <= 2048, "Reject oversized JSON/GraphQL bodies above 2048 KB before parsing."),
    ("APIGW012", "error", "Enable edge WAF and automated L7 bot challenge mitigation", lambda p: _get(p, "ddos_and_dow_finops", "waf_bot_challenge_enabled") is True, "Deploy managed WAF rulesets and edge bot scoring before origin forwarding."),
    ("APIGW013", "error", "Enforce daily Denial-of-Wallet (DoW) egress spend cap <= $2000", lambda p: isinstance(_get(p, "ddos_and_dow_finops", "daily_egress_spend_cap_usd"), (int, float)) and 10.0 <= _get(p, "ddos_and_dow_finops", "daily_egress_spend_cap_usd") <= 2000.0, "Wire automated FinOps spend circuit breakers <= $2000/day."),
    ("APIGW014", "warning", "Enable origin shield caching to absorb repetitive read floods", lambda p: _get(p, "ddos_and_dow_finops", "origin_shield_cache_enabled") is True, "Serve cacheable GET/APQ reads from edge POPs and origin shield."),
    ("APIGW015", "error", "Bound upstream origin timeout <= 10000 ms to prevent thread exhaustion", lambda p: isinstance(_get(p, "ddos_and_dow_finops", "upstream_timeout_ms"), (int, float)) and 250 <= _get(p, "ddos_and_dow_finops", "upstream_timeout_ms") <= 10000, "Enforce hard upstream proxy timeouts <= 10 seconds."),
    ("APIGW016", "warning", "Trip upstream circuit breaker when 5xx error ratio exceeds 10..40%", lambda p: isinstance(_get(p, "ddos_and_dow_finops", "circuit_breaker_error_pct"), (int, float)) and 10.0 <= _get(p, "ddos_and_dow_finops", "circuit_breaker_error_pct") <= 40.0, "Open gateway circuit breakers between 10% and 40% upstream 5xx errors."),
    ("APIGW017", "error", "Enforce edge mTLS or JWT signature verification prior to routing", lambda p: _get(p, "edge_security", "mtls_or_jwt_edge_auth") is True, "Validate JWT/JWKS or client mTLS certificates at the edge gateway."),
    ("APIGW018", "warning", "Alert FinOps/SRE when rate-limit or spend quota hits 70..90%", lambda p: isinstance(_get(p, "edge_security", "rate_limit_telemetry_alert_pct"), (int, float)) and 70.0 <= _get(p, "edge_security", "rate_limit_telemetry_alert_pct") <= 90.0, "Trigger proactive alerts at 70%-90% quota or spend burn."),
]


def audit_api_gateway_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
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
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "api-gateway-ddos-policy.json"}}}],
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
                            "name": "Laabe API Gateway, GraphQL & DDoS Cost Protection Auditor",
                            "version": "2.41.0",
                            "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        }
                    },
                    "results": sarif_results,
                }
            ],
        },
    }
