#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 367 Companion Lab (Lab #136): Webhook, API Idempotency & Payment Ledger Policy Auditor
18 deterministic rules (WHLD001..WHLD018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_webhook_ledger_policy() -> Dict[str, Any]:
    return {
        "webhook_security": {
            "hmac_sha256_required": True,
            "constant_time_compare": True,
            "replay_window_max_seconds": 300,
            "dual_secret_rotation_enabled": True,
            "tls_1_3_enforced": True,
        },
        "idempotency": {
            "idempotency_key_required": True,
            "scope_includes_tenant_route_method": True,
            "payload_sha256_conflict_409": True,
            "lock_lease_ttl_seconds": 30,
            "retention_window_hours": 48,
        },
        "payment_ledger": {
            "double_entry_enforced": True,
            "integer_minor_units_only": True,
            "append_only_immutable": True,
            "monotonic_sequence_check": True,
        },
        "outbox_and_dlq": {
            "transactional_outbox_enabled": True,
            "exponential_backoff_with_jitter": True,
            "dlq_quarantine_and_replay": True,
            "pii_pan_redacted_in_logs": True,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("WHLD001", "error", "Require HMAC-SHA256 webhook signature verification", lambda p: _get(p, "webhook_security", "hmac_sha256_required") is True, "Enable strict HMAC-SHA256 payload signing on all webhook endpoints."),
    ("WHLD002", "error", "Require constant-time HMAC signature comparison", lambda p: _get(p, "webhook_security", "constant_time_compare") is True, "Use hmac.compare_digest to prevent timing side-channel leaks."),
    ("WHLD003", "error", "Bound webhook timestamp replay window <= 300 seconds", lambda p: isinstance(_get(p, "webhook_security", "replay_window_max_seconds"), (int, float)) and 30 <= _get(p, "webhook_security", "replay_window_max_seconds") <= 300, "Enforce replay_window_max_seconds between 30s and 300s."),
    ("WHLD004", "warning", "Enable dual-secret overlap window for zero-downtime key rotation", lambda p: _get(p, "webhook_security", "dual_secret_rotation_enabled") is True, "Support current+previous signing secrets during rotation windows."),
    ("WHLD005", "error", "Enforce TLS 1.3 for outbound webhook delivery", lambda p: _get(p, "webhook_security", "tls_1_3_enforced") is True, "Require HTTPS with TLS 1.3 minimum on customer webhook receivers."),
    ("WHLD006", "error", "Require Idempotency-Key header on mutating payment APIs", lambda p: _get(p, "idempotency", "idempotency_key_required") is True, "Mandate Idempotency-Key on POST/PUT/PATCH ledger mutations."),
    ("WHLD007", "error", "Scope idempotency keys by (tenant_id, route, method, key)", lambda p: _get(p, "idempotency", "scope_includes_tenant_route_method") is True, "Prevent cross-tenant or cross-route idempotency collisions."),
    ("WHLD008", "error", "Detect payload mismatch on reused idempotency key with HTTP 409", lambda p: _get(p, "idempotency", "payload_sha256_conflict_409") is True, "Store request SHA-256 and fail closed with 409 Conflict on mutation."),
    ("WHLD009", "warning", "Bound in-flight idempotency lock lease TTL (5s..120s)", lambda p: isinstance(_get(p, "idempotency", "lock_lease_ttl_seconds"), (int, float)) and 5 <= _get(p, "idempotency", "lock_lease_ttl_seconds") <= 120, "Use bounded leases with fencing tokens to prevent zombie workers."),
    ("WHLD010", "warning", "Retain idempotency records >= 24 hours", lambda p: isinstance(_get(p, "idempotency", "retention_window_hours"), (int, float)) and _get(p, "idempotency", "retention_window_hours") >= 24, "Keep idempotency outcomes for at least 24 hours across retry storms."),
    ("WHLD011", "error", "Enforce double-entry accounting invariant (debits == credits)", lambda p: _get(p, "payment_ledger", "double_entry_enforced") is True, "Reject any journal entry where sum(debits) != sum(credits)."),
    ("WHLD012", "error", "Represent monetary amounts strictly as integer minor units", lambda p: _get(p, "payment_ledger", "integer_minor_units_only") is True, "Eliminate IEEE-754 float rounding drift via integer cents/minor units."),
    ("WHLD013", "error", "Enforce append-only immutable ledger entries (reversals via contra-entries)", lambda p: _get(p, "payment_ledger", "append_only_immutable") is True, "Never UPDATE/DELETE posted ledger rows; emit compensating entries."),
    ("WHLD014", "warning", "Verify monotonic per-account sequence ordering", lambda p: _get(p, "payment_ledger", "monotonic_sequence_check") is True, "Prevent out-of-order balance corruption with sequence checks."),
    ("WHLD015", "error", "Enable transactional outbox pattern in same ACID commit as ledger", lambda p: _get(p, "outbox_and_dlq", "transactional_outbox_enabled") is True, "Eliminate dual-write drift between database commit and event broker."),
    ("WHLD016", "warning", "Use exponential backoff with full jitter on webhook retries", lambda p: _get(p, "outbox_and_dlq", "exponential_backoff_with_jitter") is True, "Prevent thundering-herd retry storms against degraded receivers."),
    ("WHLD017", "warning", "Quarantine poison pills to DLQ with deterministic replay support", lambda p: _get(p, "outbox_and_dlq", "dlq_quarantine_and_replay") is True, "Route exhausted deliveries to DLQ after bounded retries."),
    ("WHLD018", "error", "Redact PAN/CVV/secrets in webhook and ledger telemetry logs", lambda p: _get(p, "outbox_and_dlq", "pii_pan_redacted_in_logs") is True, "Mask payment card numbers and signing secrets prior to logging."),
]


def audit_webhook_ledger_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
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
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "webhook-ledger-policy.json"}}}],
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
                            "name": "laabe-webhook-ledger-auditor",
                            "version": "2.37.0",
                            "rules": [{"id": r[0], "shortDescription": {"text": r[2]}} for r in RULE_CATALOG],
                        }
                    },
                    "results": sarif_results,
                }
            ],
        },
    }
