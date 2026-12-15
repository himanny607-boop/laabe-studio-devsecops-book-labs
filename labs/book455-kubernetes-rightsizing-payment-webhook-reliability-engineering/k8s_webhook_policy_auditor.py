#!/usr/bin/env python3
"""Kubernetes Rightsizing & Payment Webhook Reliability 18-rule static auditor + OASIS SARIF 2.1.0."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("KRWH001", "error", "VpaGoldilocksRightsizingActive", "Production Kubernetes workloads must run VPA/Goldilocks rightsizing with requests calibrated to p95 usage."),
    ("KRWH002", "error", "KarpenterSpotConsolidationEnabled", "Stateless deployments must enable Karpenter bin-packing consolidation and graceful Spot interruption drains."),
    ("KRWH003", "error", "CpuMemoryLimitsRatioBounded", "Container CPU and memory limit-to-request ratios must remain <= 2.0x to prevent hidden QoS bloat."),
    ("KRWH004", "error", "PodDisruptionBudgetEnforced", "Critical stateful services and payment webhook ingresses must enforce a valid PodDisruptionBudget."),
    ("KRWH005", "error", "WebhookHmacTimestampEnforced", "Payment webhook receivers must verify raw-body HMAC-SHA256 signatures with replay window <= 300s."),
    ("KRWH006", "error", "IdempotentEventDeduplicationActive", "Webhook handlers must enforce atomic event_id idempotency keys with >= 72h TTL prior to ledger mutation."),
    ("KRWH007", "error", "OutboxPatternAndDlqReplayEnabled", "Webhook ingress must ACK < 3s via transactional outbox/queue with bounded dead-letter replay."),
    ("KRWH008", "error", "ZeroDoubleChargeLedgerInvariant", "Payment charges, captures, and refunds must reconcile in integer micro-cents with zero double-charge drift."),
    ("KRWH009", "error", "ZeroPlaintextWebhookSecretsInLogs", "Cluster audit logs and webhook DLQ dumps must redact whsec_, sk_live_, AKIA, and bearer tokens."),
    ("KRWH010", "error", "ZeroOrphanPvcAndIdleLbAllowed", "Unattached PVCs (>7d) and zero-backend LoadBalancers must auto-reap via FinOps policy controller."),
    ("KRWH011", "error", "HmacKrwhAuditLedgerEnabled", "All K8s rightsizing overrides and webhook DLQ replays must anchor in an HMAC-SHA256 audit chain."),
    ("KRWH012", "error", "FailClosedWebhookSchemaValidation", "Incoming payment webhooks must pass strict JSON Schema & source validation before queue enqueue."),
    ("KRWH013", "warning", "ClusterCpuSlackRatioCapped", "Cluster-wide requested-vs-utilized CPU slack must stay <= 25%."),
    ("KRWH014", "warning", "ClusterMemorySlackRatioCapped", "Cluster-wide requested-vs-utilized memory slack must stay <= 20%."),
    ("KRWH015", "warning", "WebhookIngressP99LatencyCapped", "Payment webhook HTTP ACK p99 latency must remain <= 250ms."),
    ("KRWH016", "warning", "DlqUnresolvedAgeCapped", "Unresolved payment webhook DLQ events must be triaged and replayed within <= 4 hours."),
    ("KRWH017", "warning", "MandatoryKrwhAttributionTags", "Every Kubernetes namespace and webhook consumer must carry service, owner, cost_center, and env tags."),
    ("KRWH018", "warning", "WeeklyRightsizingAndWebhookDrill", "Automated K8s rightsizing sweeps and webhook chaos replay drills must run <= every 7 days."),
]


def build_hardened_krwh_policy() -> dict[str, Any]:
    """Return a compliant 2027 Kubernetes Rightsizing & Payment Webhook Reliability policy manifest."""
    return {
        "cluster_name": "laabe-prod-eks-payments",
        "vpa_goldilocks_active": True,
        "karpenter_consolidation_enabled": True,
        "max_limit_request_ratio": 1.5,
        "pdb_enforced": True,
        "webhook_hmac_replay_window_sec": 180,
        "idempotency_ttl_hours": 168,
        "outbox_dlq_replay_enabled": True,
        "micro_cent_ledger_reconciled": True,
        "log_secret_redaction_enabled": True,
        "orphan_pvc_lb_reaper_enabled": True,
        "hmac_krwh_ledger_enabled": True,
        "webhook_schema_fail_closed": True,
        "cluster_cpu_slack_pct": 14.0,
        "cluster_memory_slack_pct": 11.5,
        "webhook_ack_p99_ms": 95.0,
        "dlq_max_unresolved_hours": 1.0,
        "tags": {
            "service": "k8s-payments-core",
            "owner": "platform-reliability-sre",
            "cost_center": "cc-7300-krwh",
            "env": "production",
        },
        "sweep_interval_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "KRWH001": lambda p: bool(p.get("vpa_goldilocks_active")),
        "KRWH002": lambda p: bool(p.get("karpenter_consolidation_enabled")),
        "KRWH003": lambda p: 1.0 <= float(p.get("max_limit_request_ratio", 99.0)) <= 2.0,
        "KRWH004": lambda p: bool(p.get("pdb_enforced")),
        "KRWH005": lambda p: 30 <= int(p.get("webhook_hmac_replay_window_sec", 9999)) <= 300,
        "KRWH006": lambda p: int(p.get("idempotency_ttl_hours", 0)) >= 72,
        "KRWH007": lambda p: bool(p.get("outbox_dlq_replay_enabled")),
        "KRWH008": lambda p: bool(p.get("micro_cent_ledger_reconciled")),
        "KRWH009": lambda p: bool(p.get("log_secret_redaction_enabled")),
        "KRWH010": lambda p: bool(p.get("orphan_pvc_lb_reaper_enabled")),
        "KRWH011": lambda p: bool(p.get("hmac_krwh_ledger_enabled")),
        "KRWH012": lambda p: bool(p.get("webhook_schema_fail_closed")),
        "KRWH013": lambda p: float(p.get("cluster_cpu_slack_pct", 99.0)) <= 25.0,
        "KRWH014": lambda p: float(p.get("cluster_memory_slack_pct", 99.0)) <= 20.0,
        "KRWH015": lambda p: 1.0 <= float(p.get("webhook_ack_p99_ms", 9999.0)) <= 250.0,
        "KRWH016": lambda p: 0.0 <= float(p.get("dlq_max_unresolved_hours", 99.0)) <= 4.0,
        "KRWH017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")
        ),
        "KRWH018": lambda p: 1 <= int(p.get("sweep_interval_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_krwh_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Kubernetes Rightsizing & Payment Webhook manifest against 18 KRWH rules."""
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


def export_krwh_sarif(policy: dict[str, Any], uri: str = "krwh-policy.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON payload."""
    audit = audit_krwh_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-k8s-rightsizing-webhook-auditor",
                        "version": "2.59.0",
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
    "KRWH001": lambda p: p.__setitem__("vpa_goldilocks_active", False),
    "KRWH002": lambda p: p.__setitem__("karpenter_consolidation_enabled", False),
    "KRWH003": lambda p: p.__setitem__("max_limit_request_ratio", 6.0),
    "KRWH004": lambda p: p.__setitem__("pdb_enforced", False),
    "KRWH005": lambda p: p.__setitem__("webhook_hmac_replay_window_sec", 3600),
    "KRWH006": lambda p: p.__setitem__("idempotency_ttl_hours", 12),
    "KRWH007": lambda p: p.__setitem__("outbox_dlq_replay_enabled", False),
    "KRWH008": lambda p: p.__setitem__("micro_cent_ledger_reconciled", False),
    "KRWH009": lambda p: p.__setitem__("log_secret_redaction_enabled", False),
    "KRWH010": lambda p: p.__setitem__("orphan_pvc_lb_reaper_enabled", False),
    "KRWH011": lambda p: p.__setitem__("hmac_krwh_ledger_enabled", False),
    "KRWH012": lambda p: p.__setitem__("webhook_schema_fail_closed", False),
    "KRWH013": lambda p: p.__setitem__("cluster_cpu_slack_pct", 58.0),
    "KRWH014": lambda p: p.__setitem__("cluster_memory_slack_pct", 47.0),
    "KRWH015": lambda p: p.__setitem__("webhook_ack_p99_ms", 1450.0),
    "KRWH016": lambda p: p.__setitem__("dlq_max_unresolved_hours", 28.0),
    "KRWH017": lambda p: p["tags"].pop("cost_center", None),
    "KRWH018": lambda p: p.__setitem__("sweep_interval_days", 30),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened KRWH policy and inject a single violation."""
    p = deepcopy(build_hardened_krwh_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
