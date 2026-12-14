#!/usr/bin/env python3
"""
Book 339 Companion Lab (Lab #122) -- AI Coding Agent FinOps, Token Cost Governance & Prompt Caching Auditor
Zero-dependency Python 3.11+ engine enforcing 18 deterministic FinOps rules (AFIN001-AFIN018)
with native OASIS SARIF 2.1.0 export. Companion commercial pro kit: LS-219 ($29).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOL_NAME = "LaabeAgentFinOpsAuditor"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULES_CATALOG: Dict[str, Dict[str, str]] = {
    "AFIN001": {
        "title": "Enforce Hard Per-Session USD and Token Ceilings",
        "severity": "error",
        "cwe": "CWE-400",
        "remediation": "Set session_limits.max_session_usd <= 5.0 and max_session_tokens <= 500000.",
    },
    "AFIN002": {
        "title": "Enforce Team Daily/Monthly Quota and Fail-Closed Hard Stop",
        "severity": "error",
        "cwe": "CWE-770",
        "remediation": "Configure budgets.daily_usd_cap <= 250.0, monthly_usd_cap <= 5000.0, and hard_stop_enabled=true.",
    },
    "AFIN003": {
        "title": "Enable Prompt Caching with Pinned Static Prefix Hash",
        "severity": "error",
        "cwe": "CWE-400",
        "remediation": "Enable prompt_caching.enabled=true, prefix_hash_pinned=true, and min_cacheable_tokens >= 1024.",
    },
    "AFIN004": {
        "title": "Eliminate Dynamic Cache-Busting Tokens from Static System Prefix",
        "severity": "error",
        "cwe": "CWE-407",
        "remediation": "Remove timestamps, UUIDs, request IDs, and random nonces from system_prefix_template.",
    },
    "AFIN005": {
        "title": "Enforce Prompt-Cache Hit Ratio SLO and Minimum TTL Floor",
        "severity": "warning",
        "cwe": "CWE-770",
        "remediation": "Maintain prompt_caching.cache_hit_ratio_slo >= 0.70 and cache_ttl_seconds >= 300.",
    },
    "AFIN006": {
        "title": "Enforce Runaway Tool-Call and Identical-Error Retry Circuit-Breaker",
        "severity": "error",
        "cwe": "CWE-835",
        "remediation": "Set circuit_breaker.max_consecutive_tool_calls <= 25 and max_identical_error_retries <= 3.",
    },
    "AFIN007": {
        "title": "Enforce Multi-Tier Model Routing Across Frontier, Standard, and Mini Tiers",
        "severity": "warning",
        "cwe": "CWE-770",
        "remediation": "Enable model_routing.tiered_routing_enabled=true with at least 2 distinct tiers and mini-tier triage.",
    },
    "AFIN008": {
        "title": "Bound Context Window Size and Automatic Compaction Threshold",
        "severity": "error",
        "cwe": "CWE-770",
        "remediation": "Cap context_management.max_context_tokens <= 128000 and compaction_trigger_ratio <= 0.75.",
    },
    "AFIN009": {
        "title": "Cap Per-Turn Max Output Tokens to Prevent Generation Runaways",
        "severity": "warning",
        "cwe": "CWE-400",
        "remediation": "Set session_limits.max_output_tokens <= 8192 (and > 0).",
    },
    "AFIN010": {
        "title": "Guard File and Diff Ingestion Against Lockfiles and Oversized Blobs",
        "severity": "error",
        "cwe": "CWE-770",
        "remediation": "Set ingestion_guard.max_file_bytes <= 262144, ignore_lockfiles=true, and block_binary_files=true.",
    },
    "AFIN011": {
        "title": "Cap Parallel Subagent Fan-Out with Strict Parent Budget Inheritance",
        "severity": "error",
        "cwe": "CWE-400",
        "remediation": "Limit subagents.max_concurrent <= 6 and enforce budget_inheritance=true.",
    },
    "AFIN012": {
        "title": "Enforce CI Headless Agent Wall-Clock Timeout and Per-PR Cost Ceiling",
        "severity": "error",
        "cwe": "CWE-400",
        "remediation": "Set ci_headless.max_minutes <= 20 and max_usd_per_pr <= 3.0.",
    },
    "AFIN013": {
        "title": "Require Mandatory Chargeback Attribution Tags on Every Agent Session",
        "severity": "warning",
        "cwe": "CWE-778",
        "remediation": "Require non-empty attribution tags: tenant_id, team_id, repo_slug, and cost_center.",
    },
    "AFIN014": {
        "title": "Configure Real-Time Burn-Rate Alert Webhooks at Warning and Critical Thresholds",
        "severity": "warning",
        "cwe": "CWE-778",
        "remediation": "Configure HTTPS alert webhook with warning_ratio <= 0.80 and critical_ratio <= 0.95.",
    },
    "AFIN015": {
        "title": "Require Shadow-Billing Dry-Run Gate Before Bulk Batch Refactoring",
        "severity": "error",
        "cwe": "CWE-770",
        "remediation": "Enable batch_governance.dry_run_required=true and batch_max_usd <= 50.0.",
    },
    "AFIN016": {
        "title": "Enable Tool-Output Deduplication Cache and Stdout Truncation Cap",
        "severity": "warning",
        "cwe": "CWE-400",
        "remediation": "Set tool_cache.enabled=true and max_tool_stdout_bytes <= 32768.",
    },
    "AFIN017": {
        "title": "Prevent Raw Prompt and API Key Leakage in FinOps Telemetry Sinks",
        "severity": "error",
        "cwe": "CWE-532",
        "remediation": "Set telemetry.log_raw_prompts=false, redact_api_keys=true, and hash_session_payloads=true.",
    },
    "AFIN018": {
        "title": "Enforce Tamper-Evident HMAC-SHA256 FinOps Chargeback Ledger Retention",
        "severity": "error",
        "cwe": "CWE-354",
        "remediation": "Enable audit_ledger.hmac_enabled=true, algorithm='HMAC-SHA256', and retention_days >= 365.",
    },
}

DYNAMIC_BUSTER_PATTERNS = [
    re.compile(r"\b20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", re.IGNORECASE),
    re.compile(r"\{\{\s*(timestamp|now|uuid|request_id|nonce|epoch_ms)\s*\}\}", re.IGNORECASE),
    re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE),
    re.compile(r"\b(req_id|session_nonce|rand_seed)\s*=", re.IGNORECASE),
]


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    cwe: str
    resource: str
    message: str
    remediation: str


def hardened_reference_bundle() -> Dict[str, Any]:
    return {
        "bundle_id": "prod-agent-finops-baseline-2027",
        "session_limits": {
            "max_session_usd": 3.50,
            "max_session_tokens": 300000,
            "max_output_tokens": 4096,
        },
        "budgets": {
            "daily_usd_cap": 150.0,
            "monthly_usd_cap": 3000.0,
            "hard_stop_enabled": True,
        },
        "prompt_caching": {
            "enabled": True,
            "prefix_hash_pinned": True,
            "min_cacheable_tokens": 2048,
            "cache_hit_ratio_slo": 0.82,
            "cache_ttl_seconds": 600,
            "system_prefix_template": "You are a deterministic code review agent for repo-core v2027. Follow strict ASCII rules.",
        },
        "circuit_breaker": {
            "max_consecutive_tool_calls": 18,
            "max_identical_error_retries": 2,
        },
        "model_routing": {
            "tiered_routing_enabled": True,
            "tiers": ["mini", "standard", "frontier"],
            "default_triage_tier": "mini",
        },
        "context_management": {
            "max_context_tokens": 96000,
            "compaction_trigger_ratio": 0.70,
        },
        "ingestion_guard": {
            "max_file_bytes": 131072,
            "ignore_lockfiles": True,
            "block_binary_files": True,
        },
        "subagents": {
            "max_concurrent": 4,
            "budget_inheritance": True,
        },
        "ci_headless": {
            "max_minutes": 15,
            "max_usd_per_pr": 2.0,
        },
        "attribution": {
            "required_tags": ["tenant_id", "team_id", "repo_slug", "cost_center"],
            "tenant_id": "acme-cloud",
            "team_id": "platform-eng",
            "repo_slug": "acme/core-api",
            "cost_center": "CC-4102",
        },
        "alerting": {
            "webhook_url": "https://finops-alerts.acme.internal/hooks/agent-burn",
            "warning_ratio": 0.75,
            "critical_ratio": 0.90,
        },
        "batch_governance": {
            "dry_run_required": True,
            "batch_max_usd": 35.0,
        },
        "tool_cache": {
            "enabled": True,
            "max_tool_stdout_bytes": 16384,
        },
        "telemetry": {
            "log_raw_prompts": False,
            "redact_api_keys": True,
            "hash_session_payloads": True,
        },
        "audit_ledger": {
            "hmac_enabled": True,
            "algorithm": "HMAC-SHA256",
            "retention_days": 365,
        },
    }


def vulnerable_reference_bundle() -> Dict[str, Any]:
    return {
        "bundle_id": "vuln-agent-finops-unbounded-2027",
        "session_limits": {
            "max_session_usd": 45.0,
            "max_session_tokens": 2500000,
            "max_output_tokens": 32768,
        },
        "budgets": {
            "daily_usd_cap": 1500.0,
            "monthly_usd_cap": 40000.0,
            "hard_stop_enabled": False,
        },
        "prompt_caching": {
            "enabled": False,
            "prefix_hash_pinned": False,
            "min_cacheable_tokens": 256,
            "cache_hit_ratio_slo": 0.25,
            "cache_ttl_seconds": 60,
            "system_prefix_template": "Agent session {{timestamp}} req_id=12345 550e8400-e29b-41d4-a716-446655440000",
        },
        "circuit_breaker": {
            "max_consecutive_tool_calls": 120,
            "max_identical_error_retries": 12,
        },
        "model_routing": {
            "tiered_routing_enabled": False,
            "tiers": ["frontier"],
            "default_triage_tier": "frontier",
        },
        "context_management": {
            "max_context_tokens": 500000,
            "compaction_trigger_ratio": 0.96,
        },
        "ingestion_guard": {
            "max_file_bytes": 2097152,
            "ignore_lockfiles": False,
            "block_binary_files": False,
        },
        "subagents": {
            "max_concurrent": 24,
            "budget_inheritance": False,
        },
        "ci_headless": {
            "max_minutes": 90,
            "max_usd_per_pr": 25.0,
        },
        "attribution": {
            "required_tags": ["team_id"],
            "tenant_id": "",
            "team_id": "",
            "repo_slug": "",
            "cost_center": "",
        },
        "alerting": {
            "webhook_url": "http://insecure.local/hook",
            "warning_ratio": 0.95,
            "critical_ratio": 1.10,
        },
        "batch_governance": {
            "dry_run_required": False,
            "batch_max_usd": 450.0,
        },
        "tool_cache": {
            "enabled": False,
            "max_tool_stdout_bytes": 524288,
        },
        "telemetry": {
            "log_raw_prompts": True,
            "redact_api_keys": False,
            "hash_session_payloads": False,
        },
        "audit_ledger": {
            "hmac_enabled": False,
            "algorithm": "MD5",
            "retention_days": 30,
        },
    }


def _add(findings: List[AuditFinding], rule_id: str, resource: str, message: str) -> None:
    meta = RULES_CATALOG[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            cwe=meta["cwe"],
            resource=resource,
            message=message,
            remediation=meta["remediation"],
        )
    )


def audit_agent_finops_bundle(bundle: Dict[str, Any]) -> List[AuditFinding]:
    findings: List[AuditFinding] = []
    if not isinstance(bundle, dict):
        _add(findings, "AFIN001", "bundle", "Bundle payload must be a JSON object.")
        return findings

    # AFIN001: Per-session USD and token ceilings
    sl = bundle.get("session_limits") or {}
    max_usd = sl.get("max_session_usd", -1)
    max_tok = sl.get("max_session_tokens", -1)
    if not isinstance(max_usd, (int, float)) or max_usd <= 0 or max_usd > 5.0:
        _add(findings, "AFIN001", "session_limits.max_session_usd", f"Invalid max_session_usd={max_usd}; must be in (0, 5.0].")
    elif not isinstance(max_tok, int) or max_tok <= 0 or max_tok > 500000:
        _add(findings, "AFIN001", "session_limits.max_session_tokens", f"Invalid max_session_tokens={max_tok}; must be in (0, 500000].")

    # AFIN002: Team daily/monthly budget quota and hard stop
    bg = bundle.get("budgets") or {}
    daily = bg.get("daily_usd_cap", -1)
    monthly = bg.get("monthly_usd_cap", -1)
    hard_stop = bg.get("hard_stop_enabled") is True
    if not hard_stop or not isinstance(daily, (int, float)) or daily <= 0 or daily > 250.0 or not isinstance(monthly, (int, float)) or monthly <= 0 or monthly > 5000.0:
        _add(findings, "AFIN002", "budgets", f"Budget quota non-compliant: daily={daily}, monthly={monthly}, hard_stop={hard_stop}.")

    # AFIN003: Prompt caching enabled + pinned static prefix + min_cacheable_tokens >= 1024
    pc = bundle.get("prompt_caching") or {}
    if pc.get("enabled") is not True or pc.get("prefix_hash_pinned") is not True or int(pc.get("min_cacheable_tokens", 0) or 0) < 1024:
        _add(findings, "AFIN003", "prompt_caching", "Prompt caching must be enabled with prefix_hash_pinned=true and min_cacheable_tokens >= 1024.")

    # AFIN004: No dynamic cache-busters in system prefix
    prefix_tpl = str(pc.get("system_prefix_template", "") or "")
    if not prefix_tpl.strip() or any(p.search(prefix_tpl) for p in DYNAMIC_BUSTER_PATTERNS):
        _add(findings, "AFIN004", "prompt_caching.system_prefix_template", "System prefix is empty or contains dynamic cache-busting tokens (timestamp/UUID/nonce).")

    # AFIN005: Cache hit ratio SLO >= 0.70 and TTL >= 300s
    slo = pc.get("cache_hit_ratio_slo", 0.0)
    ttl = pc.get("cache_ttl_seconds", 0)
    if not isinstance(slo, (int, float)) or slo < 0.70 or slo > 1.0 or not isinstance(ttl, int) or ttl < 300:
        _add(findings, "AFIN005", "prompt_caching.slo", f"Cache SLO/TTL below floor: hit_ratio_slo={slo}, ttl={ttl}s.")

    # AFIN006: Tool-call & identical-error retry circuit-breaker
    cb = bundle.get("circuit_breaker") or {}
    max_tools = cb.get("max_consecutive_tool_calls", 999)
    max_retries = cb.get("max_identical_error_retries", 999)
    if not isinstance(max_tools, int) or max_tools <= 0 or max_tools > 25 or not isinstance(max_retries, int) or max_retries <= 0 or max_retries > 3:
        _add(findings, "AFIN006", "circuit_breaker", f"Runaway loop caps violated: max_tools={max_tools}, max_retries={max_retries}.")

    # AFIN007: Multi-tier model routing
    mr = bundle.get("model_routing") or {}
    tiers = mr.get("tiers") or []
    triage = str(mr.get("default_triage_tier", "")).lower()
    if mr.get("tiered_routing_enabled") is not True or not isinstance(tiers, list) or len(set(tiers)) < 2 or triage != "mini":
        _add(findings, "AFIN007", "model_routing", f"Multi-tier routing non-compliant: enabled={mr.get('tiered_routing_enabled')}, tiers={tiers}, triage={triage}.")

    # AFIN008: Context window cap & compaction trigger
    cm = bundle.get("context_management") or {}
    max_ctx = cm.get("max_context_tokens", 999999)
    comp_ratio = cm.get("compaction_trigger_ratio", 1.0)
    if not isinstance(max_ctx, int) or max_ctx <= 0 or max_ctx > 128000 or not isinstance(comp_ratio, (int, float)) or comp_ratio <= 0.1 or comp_ratio > 0.75:
        _add(findings, "AFIN008", "context_management", f"Context window/compaction out of bounds: max_context={max_ctx}, compaction_ratio={comp_ratio}.")

    # AFIN009: Per-turn max output tokens cap
    max_out = sl.get("max_output_tokens", 99999)
    if not isinstance(max_out, int) or max_out <= 0 or max_out > 8192:
        _add(findings, "AFIN009", "session_limits.max_output_tokens", f"max_output_tokens={max_out} exceeds 8192 ceiling or is invalid.")

    # AFIN010: File & diff ingestion guardrails
    ig = bundle.get("ingestion_guard") or {}
    max_fb = ig.get("max_file_bytes", 9999999)
    if not isinstance(max_fb, int) or max_fb <= 0 or max_fb > 262144 or ig.get("ignore_lockfiles") is not True or ig.get("block_binary_files") is not True:
        _add(findings, "AFIN010", "ingestion_guard", f"Ingestion guard weak: max_file_bytes={max_fb}, ignore_lockfiles={ig.get('ignore_lockfiles')}, block_binary={ig.get('block_binary_files')}.")

    # AFIN011: Parallel subagent fan-out & budget inheritance
    sa = bundle.get("subagents") or {}
    max_sub = sa.get("max_concurrent", 99)
    if not isinstance(max_sub, int) or max_sub < 1 or max_sub > 6 or sa.get("budget_inheritance") is not True:
        _add(findings, "AFIN011", "subagents", f"Subagent governance violated: max_concurrent={max_sub}, budget_inheritance={sa.get('budget_inheritance')}.")

    # AFIN012: CI headless timeout & cost-per-PR cap
    ci = bundle.get("ci_headless") or {}
    ci_min = ci.get("max_minutes", 999)
    ci_usd = ci.get("max_usd_per_pr", 999.0)
    if not isinstance(ci_min, int) or ci_min <= 0 or ci_min > 20 or not isinstance(ci_usd, (int, float)) or ci_usd <= 0 or ci_usd > 3.0:
        _add(findings, "AFIN012", "ci_headless", f"CI headless agent caps exceeded: max_minutes={ci_min}, max_usd_per_pr={ci_usd}.")

    # AFIN013: Mandatory chargeback attribution tags
    at = bundle.get("attribution") or {}
    req_tags = {"tenant_id", "team_id", "repo_slug", "cost_center"}
    present_req = set(at.get("required_tags") or [])
    missing_vals = [t for t in sorted(req_tags) if not str(at.get(t, "")).strip()]
    if not req_tags.issubset(present_req) or missing_vals:
        _add(findings, "AFIN013", "attribution", f"Missing mandatory chargeback attribution tags or values: {missing_vals}.")

    # AFIN014: Burn-rate webhook alerting
    al = bundle.get("alerting") or {}
    wurl = str(al.get("webhook_url", "") or "")
    warn_r = al.get("warning_ratio", 1.0)
    crit_r = al.get("critical_ratio", 2.0)
    if not wurl.startswith("https://") or not isinstance(warn_r, (int, float)) or warn_r <= 0 or warn_r > 0.80 or not isinstance(crit_r, (int, float)) or crit_r <= warn_r or crit_r > 0.95:
        _add(findings, "AFIN014", "alerting", f"Burn-rate alerting misconfigured: url={wurl}, warn={warn_r}, crit={crit_r}.")

    # AFIN015: Shadow-billing dry-run gate for bulk batch runs
    bat = bundle.get("batch_governance") or {}
    bat_usd = bat.get("batch_max_usd", 999.0)
    if bat.get("dry_run_required") is not True or not isinstance(bat_usd, (int, float)) or bat_usd <= 0 or bat_usd > 50.0:
        _add(findings, "AFIN015", "batch_governance", f"Batch dry-run gate missing or cap > $50: dry_run={bat.get('dry_run_required')}, cap={bat_usd}.")

    # AFIN016: Tool-output deduplication cache & stdout truncation
    tc = bundle.get("tool_cache") or {}
    max_stdout = tc.get("max_tool_stdout_bytes", 999999)
    if tc.get("enabled") is not True or not isinstance(max_stdout, int) or max_stdout <= 0 or max_stdout > 32768:
        _add(findings, "AFIN016", "tool_cache", f"Tool-output cache disabled or stdout cap > 32KiB: enabled={tc.get('enabled')}, cap={max_stdout}.")

    # AFIN017: Zero-leakage FinOps telemetry
    tel = bundle.get("telemetry") or {}
    if tel.get("log_raw_prompts") is not False or tel.get("redact_api_keys") is not True or tel.get("hash_session_payloads") is not True:
        _add(findings, "AFIN017", "telemetry", "Telemetry must disable log_raw_prompts and enable redact_api_keys and hash_session_payloads.")

    # AFIN018: Tamper-evident HMAC-SHA256 billing ledger
    led = bundle.get("audit_ledger") or {}
    ret = led.get("retention_days", 0)
    if led.get("hmac_enabled") is not True or str(led.get("algorithm", "")).upper() != "HMAC-SHA256" or not isinstance(ret, int) or ret < 365:
        _add(findings, "AFIN018", "audit_ledger", f"Audit ledger must use HMAC-SHA256 with >= 365d retention: {led}.")

    return findings


def export_sarif_210(findings: List[AuditFinding], target_uri: str = "agent_finops_bundle.json") -> Dict[str, Any]:
    rules = []
    for rid in sorted(RULES_CATALOG):
        meta = RULES_CATALOG[rid]
        rules.append(
            {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": meta["severity"]},
                "properties": {"cwe": meta["cwe"], "tags": ["finops", "ai-agent", "prompt-caching"]},
            }
        )

    results = []
    for f in findings:
        fp = hashlib.sha256(f"{f.rule_id}:{f.resource}:{f.message}".encode("utf-8")).hexdigest()[:32]
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity,
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target_uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [{"fullyQualifiedName": f.resource}],
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fp},
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="AI Coding Agent FinOps & Prompt Caching Auditor (AFIN001-AFIN018)")
    parser.add_argument("--list-rules", action="store_true", help="List all 18 deterministic rules")
    parser.add_argument("--audit", type=str, help="Path to JSON FinOps bundle")
    parser.add_argument("--format", choices=["json", "sarif"], default="json", help="Output format")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES_CATALOG, indent=2, sort_keys=True))
        return 0
    if args.audit:
        p = Path(args.audit)
        bundle = json.loads(p.read_text(encoding="utf-8"))
        findings = audit_agent_finops_bundle(bundle)
        if args.format == "sarif":
            print(json.dumps(export_sarif_210(findings, target_uri=p.name), indent=2))
        else:
            print(json.dumps({"finding_count": len(findings), "findings": [asdict(f) for f in findings]}, indent=2))
        return 1 if any(f.severity == "error" for f in findings) else 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
