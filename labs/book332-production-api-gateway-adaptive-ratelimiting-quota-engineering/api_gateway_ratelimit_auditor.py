#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #119 (Book 332) -- Production API Gateway, Adaptive Rate-Limiting & Quota Engineering Auditor
Zero-dependency Python 3.11+ stdlib implementation with 18 deterministic rules (APG001-APG018)
and native OASIS SARIF 2.1.0 export.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional

TOOL_NAME = "LaabeApiGatewayRateLimitAuditor"
TOOL_VERSION = "2027.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULES: Dict[str, Dict[str, str]] = {
    "APG001": {
        "name": "MissingRateLimitOnPublicRoute",
        "severity": "error",
        "cwe": "CWE-770",
        "summary": "Public or external API route has no active rate-limiting policy or configures unlimited RPS.",
        "remediation": "Enforce explicit sustained RPS and burst limits on 100% of external API routes.",
    },
    "APG002": {
        "name": "FixedWindowBoundaryBurstVulnerability",
        "severity": "error",
        "cwe": "CWE-770",
        "summary": "High-traffic or sensitive route uses naive fixed-window counters susceptible to 2x boundary-edge bursts.",
        "remediation": "Replace fixed-window counters with GCRA, token bucket, or sliding-window counter algorithms.",
    },
    "APG003": {
        "name": "UnsafeBurstToSustainedRatio",
        "severity": "warning",
        "cwe": "CWE-400",
        "summary": "Burst capacity exceeds 5x sustained RPS or is <= 0, risking downstream thundering-herd saturation.",
        "remediation": "Constrain burst capacity to 1x-5x sustained RPS aligned with upstream connection-pool capacity.",
    },
    "APG004": {
        "name": "SpoofableClientIdentityKeyXffTrust",
        "severity": "error",
        "cwe": "CWE-290",
        "summary": "Rate-limit key trusts raw X-Forwarded-For without trusted proxy hop count or lacks authenticated tenant key.",
        "remediation": "Derive client IP strictly via trusted_proxy_hops or key authenticated routes on verified tenant_id/api_key_hash.",
    },
    "APG005": {
        "name": "MissingMultiTenantQuotaIsolation",
        "severity": "error",
        "cwe": "CWE-770",
        "summary": "Multi-tenant API lacks per-tenant quota isolation or allows a single tenant to consume > 40% of global pool.",
        "remediation": "Enforce per-tenant quota caps and noisy-neighbor ceiling <= 40% of global gateway capacity.",
    },
    "APG006": {
        "name": "MissingCostWeightedLimitingForExpensiveEndpoint",
        "severity": "error",
        "cwe": "CWE-400",
        "summary": "Compute-heavy endpoint (GraphQL/LLM/search/export) charges flat 1-unit cost instead of weighted token cost.",
        "remediation": "Assign explicit cost_weight >= 5 or dynamic query-complexity cost accounting on expensive routes.",
    },
    "APG007": {
        "name": "MissingAdaptiveConcurrencyAndLoadShedding",
        "severity": "error",
        "cwe": "CWE-400",
        "summary": "Gateway lacks AIMD/Vegas adaptive concurrency limits or p99 latency load-shedding guardrails.",
        "remediation": "Enable adaptive concurrency limiting with bounded min/max inflight ceilings and p99 target latency.",
    },
    "APG008": {
        "name": "MissingPriorityQueueingForCriticalTraffic",
        "severity": "warning",
        "cwe": "CWE-770",
        "summary": "Critical Tier-0 routes (health, auth, payments, webhooks) lack priority isolation from bulk traffic shedding.",
        "remediation": "Assign distinct priority tiers (P0-P3) so load shedding drops P3 bulk traffic before P0/P1 traffic.",
    },
    "APG009": {
        "name": "MissingRetryAfterOrRfcRateLimitHeaders",
        "severity": "warning",
        "cwe": "CWE-755",
        "summary": "HTTP 429 throttle responses omit Retry-After or IETF RateLimit-Limit/Remaining/Reset headers.",
        "remediation": "Emit RFC-compliant Retry-After and RateLimit-* headers on every throttled and metered response.",
    },
    "APG010": {
        "name": "UnsafeFailOpenOnSensitiveRouteStoreOutage",
        "severity": "error",
        "cwe": "CWE-636",
        "summary": "Sensitive auth/billing/login route fails completely open during Redis/store outage instead of local fallback or fail-closed.",
        "remediation": "Configure local_fallback or fail_closed outage mode for all auth, payment, and credential routes.",
    },
    "APG011": {
        "name": "NonAtomicDistributedCounterRaceCondition",
        "severity": "error",
        "cwe": "CWE-362",
        "summary": "Distributed rate-limit store uses non-atomic GET+SET updates instead of atomic Lua/CAS GCRA scripts.",
        "remediation": "Execute rate-limit state updates atomically via Redis Lua script or compare-and-swap (CAS) GCRA.",
    },
    "APG012": {
        "name": "MissingUpstreamTimeoutRetryBudgetOrCircuitBreaker",
        "severity": "error",
        "cwe": "CWE-400",
        "summary": "Upstream proxy route lacks bounded timeout <= 10s, retry budget <= 20%, or circuit-breaker error trip.",
        "remediation": "Enforce upstream timeout <= 10000ms, retry_budget_pct <= 20, and active circuit breaker.",
    },
    "APG013": {
        "name": "UnboundedRequestBodyOrHeaderSizeCap",
        "severity": "error",
        "cwe": "CWE-770",
        "summary": "Gateway permits request payloads > 10MB or header blocks > 16KB without route-level size caps.",
        "remediation": "Cap max_body_bytes <= 10485760 (10MB) and max_header_bytes <= 16384 (16KB) at edge ingress.",
    },
    "APG014": {
        "name": "WeakBruteForceCapOnAuthOrOtpRoute",
        "severity": "error",
        "cwe": "CWE-307",
        "summary": "Login, OTP, or password-reset endpoint exceeds brute-force ceiling (> 10 requests/minute per IP+account).",
        "remediation": "Clamp auth/OTP endpoints to <= 10 req/min per IP+account composite key with progressive backoff.",
    },
    "APG015": {
        "name": "MissingJitteredBackoffOrExcessiveRetries",
        "severity": "warning",
        "cwe": "CWE-400",
        "summary": "Gateway/SDK retry configuration omits full jitter or exceeds 3 retry attempts, amplifying retry storms.",
        "remediation": "Use capped exponential backoff with full jitter and max_retries <= 3.",
    },
    "APG016": {
        "name": "MissingBillingQuotaSoftWarnHardCapOrIdempotency",
        "severity": "warning",
        "cwe": "CWE-755",
        "summary": "Tenant billing quota lacks 80% soft warning, 100% hard enforcement, or idempotent metering deduplication.",
        "remediation": "Configure soft_warn_pct in [70, 90], hard_cap_enforced=True, and idempotency_key deduplication.",
    },
    "APG017": {
        "name": "MissingShadowModeCanaryBeforeLimitEnforcement",
        "severity": "warning",
        "cwe": "CWE-693",
        "summary": "Rate-limit policy rollouts bypass shadow/dry-run observation mode prior to production enforcement.",
        "remediation": "Require >= 24h shadow-mode telemetry validation before promoting tightened rate-limit rules.",
    },
    "APG018": {
        "name": "GatewayPolicyAuditLedgerIntegrityFailure",
        "severity": "error",
        "cwe": "CWE-354",
        "summary": "Tamper-evident HMAC-SHA256 gateway policy and throttle audit ledger is missing or failed verification.",
        "remediation": "Record policy updates and throttle escalations in a verified HMAC-SHA256 chained audit ledger.",
    },
}

SAFE_ALGORITHMS = {"gcra", "token_bucket", "sliding_window_counter", "sliding_window_log"}
SAFE_SENSITIVE_OUTAGE_MODES = {"fail_closed", "local_fallback"}
EXPENSIVE_ROUTE_KINDS = {"graphql", "llm", "search", "export", "report", "analytics"}
AUTH_ROUTE_KINDS = {"login", "auth", "otp", "password_reset", "token"}


@dataclass
class Finding:
    rule_id: str
    severity: str
    cwe: str
    resource: str
    message: str
    remediation: str


def _add(findings: List[Finding], rule_id: str, resource: str, message: str) -> None:
    meta = RULES[rule_id]
    findings.append(
        Finding(
            rule_id=rule_id,
            severity=meta["severity"],
            cwe=meta["cwe"],
            resource=resource,
            message=message,
            remediation=meta["remediation"],
        )
    )


def audit_gateway_config(config: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Finding] = []
    routes = config.get("routes") or []

    for r in routes:
        path = str(r.get("path", "/unknown"))
        res = f"route:{path}"
        is_public = bool(r.get("public", True))
        kind = str(r.get("kind", "standard")).lower()
        rl = r.get("rate_limit") or {}
        enabled = bool(rl.get("enabled", False))
        rps = float(rl.get("sustained_rps", 0.0))
        burst = float(rl.get("burst", 0.0))
        algo = str(rl.get("algorithm", "")).lower()

        # APG001: Missing rate limit on public route
        if is_public and (not enabled or rps <= 0.0):
            _add(findings, "APG001", res, f"Public route '{path}' lacks active rate limit (enabled={enabled}, rps={rps}).")

        # APG002: Fixed window vulnerability
        if enabled and algo not in SAFE_ALGORITHMS:
            _add(findings, "APG002", res, f"Route '{path}' uses unsafe algorithm '{algo}' (requires GCRA/token_bucket/sliding_window).")

        # APG003: Burst-to-sustained ratio
        if enabled and rps > 0.0:
            if burst <= 0.0 or burst > rps * 5.0:
                _add(findings, "APG003", res, f"Route '{path}' burst={burst} exceeds safe 5x sustained RPS ceiling ({rps * 5.0:.1f}).")

        # APG004: Spoofable client identity key / XFF trust
        key_src = str(rl.get("key_source", "")).lower()
        trusted_hops = int(rl.get("trusted_proxy_hops", 0))
        if key_src == "raw_xff" or (key_src == "xff" and trusted_hops < 1) or not key_src:
            _add(findings, "APG004", res, f"Route '{path}' has spoofable key_source='{key_src}' (trusted_proxy_hops={trusted_hops}).")
        if r.get("authenticated") and key_src in {"ip", "xff", "raw_xff"}:
            _add(findings, "APG004", res, f"Authenticated route '{path}' keys rate limit on IP instead of verified tenant_id/api_key_hash.")

        # APG006: Cost-weighted limiting for expensive endpoints
        cost_weight = float(rl.get("cost_weight", 1.0))
        if kind in EXPENSIVE_ROUTE_KINDS and cost_weight < 5.0 and not rl.get("dynamic_complexity_cost", False):
            _add(findings, "APG006", res, f"Expensive '{kind}' route '{path}' charges flat cost_weight={cost_weight} (< 5).")

        # APG008: Priority tier
        if r.get("critical_tier0") and str(r.get("priority_tier", "P3")) not in {"P0", "P1"}:
            _add(findings, "APG008", res, f"Critical route '{path}' has priority_tier='{r.get('priority_tier')}' instead of P0/P1.")

        # APG009: RFC / Retry-After headers
        headers = rl.get("response_headers") or {}
        if enabled and (not headers.get("retry_after") or not headers.get("ietf_ratelimit_headers")):
            _add(findings, "APG009", res, f"Route '{path}' omits Retry-After or IETF RateLimit-* headers on throttle responses.")

        # APG010: Outage failover on sensitive route
        outage_mode = str(rl.get("store_outage_mode", "fail_open")).lower()
        if (kind in AUTH_ROUTE_KINDS or r.get("billing_sensitive")) and outage_mode not in SAFE_SENSITIVE_OUTAGE_MODES:
            _add(findings, "APG010", res, f"Sensitive route '{path}' configured with unsafe store_outage_mode='{outage_mode}'.")

        # APG012: Upstream timeout, retry budget, circuit breaker
        up = r.get("upstream") or {}
        timeout_ms = int(up.get("timeout_ms", 0))
        retry_budget = float(up.get("retry_budget_pct", 100.0))
        cb_enabled = bool(up.get("circuit_breaker_enabled", False))
        if timeout_ms <= 0 or timeout_ms > 10000 or retry_budget > 20.0 or not cb_enabled:
            _add(
                findings,
                "APG012",
                res,
                f"Route '{path}' upstream guardrail weak (timeout_ms={timeout_ms}, retry_budget_pct={retry_budget}, cb={cb_enabled}).",
            )

        # APG013: Body & header size caps
        max_body = int(r.get("max_body_bytes", 0))
        max_hdr = int(r.get("max_header_bytes", 0))
        if max_body <= 0 or max_body > 10 * 1024 * 1024 or max_hdr <= 0 or max_hdr > 16384:
            _add(findings, "APG013", res, f"Route '{path}' payload/header caps unsafe (max_body={max_body}, max_header={max_hdr}).")

        # APG014: Brute-force ceiling on auth/OTP route
        if kind in AUTH_ROUTE_KINDS:
            rpm = float(rl.get("max_rpm_per_identity", rps * 60.0))
            if rpm > 10.0 or not rl.get("composite_ip_account_key", False):
                _add(
                    findings,
                    "APG014",
                    res,
                    f"Auth/OTP route '{path}' permits {rpm:.1f} req/min or lacks composite IP+account key.",
                )

    # APG005: Multi-tenant quota isolation
    tenancy = config.get("multi_tenant_quotas") or {}
    if not tenancy.get("per_tenant_isolation_enabled") or float(tenancy.get("max_single_tenant_share_pct", 100.0)) > 40.0:
        _add(
            findings,
            "APG005",
            "multi_tenant_quotas",
            f"Multi-tenant isolation weak (enabled={tenancy.get('per_tenant_isolation_enabled')}, max_share={tenancy.get('max_single_tenant_share_pct')}%).",
        )

    # APG007: Adaptive concurrency & load shedding
    adaptive = config.get("adaptive_concurrency") or {}
    if (
        not adaptive.get("enabled")
        or str(adaptive.get("algorithm", "")).lower() not in {"aimd", "vegas", "gradient2", "littles_law"}
        or int(adaptive.get("target_p99_ms", 0)) <= 0
        or int(adaptive.get("max_inflight", 0)) <= int(adaptive.get("min_inflight", 0))
    ):
        _add(findings, "APG007", "adaptive_concurrency", "Adaptive concurrency limiter or p99 load-shedding guardrail is disabled/invalid.")

    # APG011: Atomic distributed store
    store = config.get("distributed_store") or {}
    if not store.get("atomic_lua_or_cas", False):
        _add(findings, "APG011", "distributed_store", "Distributed rate-limit store uses non-atomic counter updates (race condition risk).")

    # APG015: Retry backoff & jitter
    retry_pol = config.get("retry_policy") or {}
    if not retry_pol.get("full_jitter") or int(retry_pol.get("max_retries", 99)) > 3:
        _add(
            findings,
            "APG015",
            "retry_policy",
            f"Retry policy risks retry storms (full_jitter={retry_pol.get('full_jitter')}, max_retries={retry_pol.get('max_retries')}).",
        )

    # APG016: Billing quota soft-warn, hard-cap, idempotency
    billing = config.get("billing_quota") or {}
    soft_warn = float(billing.get("soft_warn_pct", 0.0))
    if not (70.0 <= soft_warn <= 90.0) or not billing.get("hard_cap_enforced") or not billing.get("idempotency_dedup_enabled"):
        _add(findings, "APG016", "billing_quota", "Billing quota lacks 70-90% soft warn, hard cap enforcement, or idempotent metering.")

    # APG017: Shadow mode canary rollout
    rollout = config.get("policy_rollout") or {}
    if not rollout.get("shadow_mode_required") or int(rollout.get("min_shadow_hours", 0)) < 24:
        _add(findings, "APG017", "policy_rollout", "Rate-limit policy changes lack mandatory >= 24h shadow/dry-run validation.")

    # APG018: Audit ledger
    ledger = config.get("audit_ledger") or {}
    if not ledger.get("hmac_enabled") or not ledger.get("chain_verified") or int(ledger.get("entry_count", 0)) < 1:
        _add(findings, "APG018", "audit_ledger", "Gateway HMAC-SHA256 audit ledger is disabled, empty, or failed verification.")

    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    score = max(0, 100 - errors * 10 - warnings * 4)
    decision = "PASS" if errors == 0 and warnings == 0 else ("WARN" if errors == 0 else "FAIL")

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "decision": decision,
        "score": score,
        "summary": {
            "total_findings": len(findings),
            "errors": errors,
            "warnings": warnings,
            "rules_checked": len(RULES),
        },
        "findings": [asdict(f) for f in findings],
    }


def export_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    rules_arr = [
        {
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["summary"]},
            "help": {"text": meta["remediation"]},
            "properties": {"cwe": meta["cwe"], "severity": meta["severity"]},
        }
        for rid, meta in sorted(RULES.items())
    ]
    results_arr = [
        {
            "ruleId": f["rule_id"],
            "level": "error" if f["severity"] == "error" else "warning",
            "message": {"text": f["message"]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["resource"]}}}],
            "properties": {"cwe": f["cwe"], "remediation": f["remediation"]},
        }
        for f in report.get("findings", [])
    ]
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": TOOL_NAME, "version": TOOL_VERSION, "rules": rules_arr}},
                "results": results_arr,
            }
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Production API Gateway & Adaptive Rate-Limiting Auditor")
    parser.add_argument("config", help="Path to JSON gateway policy config")
    parser.add_argument("--sarif", help="Optional output path for OASIS SARIF 2.1.0 report")
    args = parser.parse_args(argv)

    with open(args.config, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    report = audit_gateway_config(cfg)
    if args.sarif:
        sarif = export_sarif(report)
        with open(args.sarif, "w", encoding="utf-8") as sf:
            json.dump(sarif, sf, indent=2, sort_keys=True)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["decision"] == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())
