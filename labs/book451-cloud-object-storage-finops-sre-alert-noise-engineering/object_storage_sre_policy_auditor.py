#!/usr/bin/env python3
"""Cloud Object-Storage FinOps & SRE Alert-Noise Engineering 18-rule static auditor + OASIS SARIF 2.1.0."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("COSF001", "error", "LifecycleTieringPoliciesActive", "All object-storage buckets must enforce automated IA/Glacier lifecycle tiering transitions."),
    ("COSF002", "error", "IncompleteMultipartAbortCapped", "Incomplete S3/R2/GCS multipart uploads must auto-abort within <= 7 days."),
    ("COSF003", "error", "ZeroEgressArbitrageRoutingEnabled", "High-egress public media/artifacts must route via zero-egress R2/CDN origin shield."),
    ("COSF004", "error", "NoncurrentVersionExpirationCapped", "Versioned buckets must expire noncurrent object versions within <= 90 days."),
    ("COSF005", "error", "MultiWindowSloBurnRatePaging", "Critical SRE pages must use multi-window multi-burn-rate SLO alerts rather than raw CPU/5xx spikes."),
    ("COSF006", "error", "ActionablePageRatioEnforced", "At least 85% of on-call pages must require human remediation (zero pure informational pages)."),
    ("COSF007", "error", "AlertDeduplicationAndInhibitionActive", "Alertmanager/on-call routers must group, deduplicate, and inhibit downstream cascade storms."),
    ("COSF008", "error", "RunbookUrlMandatoryOnAllPages", "Every paging alert rule must attach a tested, non-empty remediation runbook URL."),
    ("COSF009", "error", "ZeroPlaintextStorageKeysInAlertLogs", "Bucket telemetry and alert payloads must redact AWS/R2/GCP access keys and bearer tokens."),
    ("COSF010", "error", "SmallObjectCompactionPipelineEnabled", "Buckets with >40% sub-128KB objects must run Parquet/tar compaction to eliminate per-PUT fee bloat."),
    ("COSF011", "error", "HmacCosfAuditLedgerEnabled", "All lifecycle policy edits, bucket deletions, and alert silences must anchor in HMAC-SHA256."),
    ("COSF012", "error", "PublicBucketAndAclBlocked", "Production FinOps buckets must enforce Block Public Access and disable legacy ACLs."),
    ("COSF013", "warning", "StorageEgressToTotalRatioCapped", "Cloud object-storage egress spend must stay <= 12% of total monthly storage + delivery bill."),
    ("COSF014", "warning", "UnreferencedColdDataRatioCapped", "Unaccessed >180-day hot-tier objects must remain <= 5% of total stored TiB."),
    ("COSF015", "warning", "AlertFlapRateBelowThreshold", "Flapping alert transitions (resolve/re-fire <15m) must stay <= 3% of total weekly alerts."),
    ("COSF016", "warning", "MeanTimeToAcknowledgeCapped", "Primary on-call MTTA for Tier-1 SLO burn pages must stay <= 5 minutes."),
    ("COSF017", "warning", "MandatoryCosfAttributionTags", "Every bucket and alert routing group must carry service, owner, cost_center, and env tags."),
    ("COSF018", "warning", "WeeklyStorageAndNoiseSweep", "Automated storage lifecycle + alert-noise hygiene sweeps must run <= every 7 days."),
]


def build_hardened_cosf_policy() -> dict[str, Any]:
    """Return a compliant 2027 Cloud Object-Storage FinOps & SRE Alert-Noise policy manifest."""
    return {
        "org_name": "laabe-storage-sre-prod",
        "lifecycle_tiering_active": True,
        "multipart_abort_days": 3,
        "zero_egress_arbitrage_enabled": True,
        "noncurrent_version_expire_days": 30,
        "multi_window_slo_burn_paging": True,
        "actionable_page_ratio_pct": 92.0,
        "alert_dedup_inhibition_active": True,
        "runbook_url_coverage_pct": 100.0,
        "telemetry_secret_redaction_enabled": True,
        "small_object_compaction_enabled": True,
        "hmac_cosf_ledger_enabled": True,
        "public_bucket_acl_blocked": True,
        "egress_cost_share_pct": 6.5,
        "stale_hot_tier_pct": 1.8,
        "alert_flap_rate_pct": 1.2,
        "p95_mtta_minutes": 3.0,
        "tags": {
            "service": "object-storage-sre-plane",
            "owner": "finops-reliability-eng",
            "cost_center": "cc-7200-cosf",
            "env": "production",
        },
        "hygiene_sweep_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "COSF001": lambda p: bool(p.get("lifecycle_tiering_active")),
        "COSF002": lambda p: 1 <= int(p.get("multipart_abort_days", 999)) <= 7,
        "COSF003": lambda p: bool(p.get("zero_egress_arbitrage_enabled")),
        "COSF004": lambda p: 1 <= int(p.get("noncurrent_version_expire_days", 999)) <= 90,
        "COSF005": lambda p: bool(p.get("multi_window_slo_burn_paging")),
        "COSF006": lambda p: float(p.get("actionable_page_ratio_pct", 0.0)) >= 85.0,
        "COSF007": lambda p: bool(p.get("alert_dedup_inhibition_active")),
        "COSF008": lambda p: float(p.get("runbook_url_coverage_pct", 0.0)) >= 100.0,
        "COSF009": lambda p: bool(p.get("telemetry_secret_redaction_enabled")),
        "COSF010": lambda p: bool(p.get("small_object_compaction_enabled")),
        "COSF011": lambda p: bool(p.get("hmac_cosf_ledger_enabled")),
        "COSF012": lambda p: bool(p.get("public_bucket_acl_blocked")),
        "COSF013": lambda p: float(p.get("egress_cost_share_pct", 99.0)) <= 12.0,
        "COSF014": lambda p: float(p.get("stale_hot_tier_pct", 99.0)) <= 5.0,
        "COSF015": lambda p: float(p.get("alert_flap_rate_pct", 99.0)) <= 3.0,
        "COSF016": lambda p: 0.1 <= float(p.get("p95_mtta_minutes", 99.0)) <= 5.0,
        "COSF017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")
        ),
        "COSF018": lambda p: 1 <= int(p.get("hygiene_sweep_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_cosf_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Cloud Object-Storage FinOps & SRE Alert-Noise manifest against 18 COSF rules."""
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


def export_cosf_sarif(policy: dict[str, Any], uri: str = "cosf-policy.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON payload."""
    audit = audit_cosf_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-object-storage-finops-sre-auditor",
                        "version": "2.58.0",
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
    "COSF001": lambda p: p.__setitem__("lifecycle_tiering_active", False),
    "COSF002": lambda p: p.__setitem__("multipart_abort_days", 45),
    "COSF003": lambda p: p.__setitem__("zero_egress_arbitrage_enabled", False),
    "COSF004": lambda p: p.__setitem__("noncurrent_version_expire_days", 365),
    "COSF005": lambda p: p.__setitem__("multi_window_slo_burn_paging", False),
    "COSF006": lambda p: p.__setitem__("actionable_page_ratio_pct", 42.0),
    "COSF007": lambda p: p.__setitem__("alert_dedup_inhibition_active", False),
    "COSF008": lambda p: p.__setitem__("runbook_url_coverage_pct", 65.0),
    "COSF009": lambda p: p.__setitem__("telemetry_secret_redaction_enabled", False),
    "COSF010": lambda p: p.__setitem__("small_object_compaction_enabled", False),
    "COSF011": lambda p: p.__setitem__("hmac_cosf_ledger_enabled", False),
    "COSF012": lambda p: p.__setitem__("public_bucket_acl_blocked", False),
    "COSF013": lambda p: p.__setitem__("egress_cost_share_pct", 34.0),
    "COSF014": lambda p: p.__setitem__("stale_hot_tier_pct", 22.0),
    "COSF015": lambda p: p.__setitem__("alert_flap_rate_pct", 18.0),
    "COSF016": lambda p: p.__setitem__("p95_mtta_minutes", 19.0),
    "COSF017": lambda p: p["tags"].pop("cost_center", None),
    "COSF018": lambda p: p.__setitem__("hygiene_sweep_days", 30),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened COSF policy and inject a single violation."""
    p = deepcopy(build_hardened_cosf_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
