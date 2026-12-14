#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 395 Companion Lab (Lab #150): Event-Driven Resilience — Kafka, SQS & DLQ Policy Auditor
18 deterministic rules (EVDLQ001..EVDLQ018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_event_dlq_policy() -> Dict[str, Any]:
    """Return a baseline 2027 production Kafka/SQS/DLQ resilience policy passing all 18 rules."""
    return {
        "broker_and_producer": {
            "acks_all_min_isr_enforced": True,
            "idempotent_producer_enabled": True,
            "max_poll_interval_bound_ms": 180000,
            "schema_registry_compatibility_mode": "FULL_TRANSITIVE",
            "outbox_cdc_transactional_enabled": True,
            "kms_encryption_in_transit_and_rest": True,
        },
        "dlq_and_consumer": {
            "dlq_topic_and_sqs_redrive_enabled": True,
            "sqs_max_receive_count": 3,
            "visibility_timeout_to_handler_ratio": 7.5,
            "exponential_backoff_jitter_enabled": True,
            "consumer_idempotency_dedup_store_enabled": True,
            "poison_pill_quarantine_isolated": True,
        },
        "replay_and_slo": {
            "partition_skew_alert_threshold_pct": 10.0,
            "dlq_retention_hours_min": 336,
            "dlq_replay_rate_limit_enforced": True,
            "consumer_lag_slo_seconds_max": 20.0,
            "mandatory_event_ownership_tags": True,
            "automated_dlq_replay_drill_days_max": 30,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("EVDLQ001", "error", "Enforce Kafka acks=all with min.insync.replicas >= 2 for durable commits",
     lambda p: _get(p, "broker_and_producer", "acks_all_min_isr_enforced") is True,
     "Configure acks=all and min.insync.replicas >= 2 across all Tier-0/1 topics."),
    ("EVDLQ002", "error", "Enable idempotent Kafka producers to eliminate retry-induced duplicates",
     lambda p: _get(p, "broker_and_producer", "idempotent_producer_enabled") is True,
     "Set enable.idempotence=true and max.in.flight.requests.per.connection <= 5."),
    ("EVDLQ003", "warning", "Bound max.poll.interval.ms <= 300000 ms to avoid rebalance storms",
     lambda p: isinstance(_get(p, "broker_and_producer", "max_poll_interval_bound_ms"), (int, float)) and 10000 <= _get(p, "broker_and_producer", "max_poll_interval_bound_ms") <= 300000,
     "Cap batch size and max.poll.interval.ms <= 300000 ms with async heartbeat safety."),
    ("EVDLQ004", "error", "Mandate dead-letter topics and SQS redrive policies on every async consumer",
     lambda p: _get(p, "dlq_and_consumer", "dlq_topic_and_sqs_redrive_enabled") is True,
     "Attach a dedicated DLQ/redrive target to every Kafka consumer group and SQS queue."),
    ("EVDLQ005", "error", "Bound SQS maxReceiveCount between 1 and 5 to quarantine poison pills early",
     lambda p: isinstance(_get(p, "dlq_and_consumer", "sqs_max_receive_count"), int) and 1 <= _get(p, "dlq_and_consumer", "sqs_max_receive_count") <= 5,
     "Set SQS RedrivePolicy maxReceiveCount between 1 and 5 before routing to DLQ."),
    ("EVDLQ006", "error", "Enforce SQS VisibilityTimeout >= 6x p99 consumer handler runtime",
     lambda p: isinstance(_get(p, "dlq_and_consumer", "visibility_timeout_to_handler_ratio"), (int, float)) and _get(p, "dlq_and_consumer", "visibility_timeout_to_handler_ratio") >= 6.0,
     "Set VisibilityTimeout >= 6x p99 handler duration or extend leases dynamically."),
    ("EVDLQ007", "warning", "Require exponential backoff with full jitter on transient retries",
     lambda p: _get(p, "dlq_and_consumer", "exponential_backoff_jitter_enabled") is True,
     "Use capped exponential backoff + full jitter so retry bursts do not amplify outages."),
    ("EVDLQ008", "error", "Enforce consumer-side idempotency deduplication store for at-least-once delivery",
     lambda p: _get(p, "dlq_and_consumer", "consumer_idempotency_dedup_store_enabled") is True,
     "Persist idempotency_key + payload hash atomically inside the consumer transaction."),
    ("EVDLQ009", "error", "Enforce strict Schema Registry compatibility (BACKWARD_TRANSITIVE or FULL_TRANSITIVE)",
     lambda p: _get(p, "broker_and_producer", "schema_registry_compatibility_mode") in {"BACKWARD", "BACKWARD_TRANSITIVE", "FULL", "FULL_TRANSITIVE"},
     "Block breaking Avro/Protobuf/JSON Schema changes at CI and broker admission."),
    ("EVDLQ010", "error", "Use Transactional Outbox / CDC instead of fragile DB+Broker dual-writes",
     lambda p: _get(p, "broker_and_producer", "outbox_cdc_transactional_enabled") is True,
     "Commit domain state and outbox events in one local DB transaction tailed via CDC."),
    ("EVDLQ011", "warning", "Cap partition hot-key skew <= 15% of topic throughput",
     lambda p: isinstance(_get(p, "replay_and_slo", "partition_skew_alert_threshold_pct"), (int, float)) and 1.0 <= _get(p, "replay_and_slo", "partition_skew_alert_threshold_pct") <= 15.0,
     "Salt high-cardinality partition keys and alert when any partition skews > 15%."),
    ("EVDLQ012", "warning", "Retain DLQ messages >= 336 hours (14 days) to guarantee safe forensic replay",
     lambda p: isinstance(_get(p, "replay_and_slo", "dlq_retention_hours_min"), int) and _get(p, "replay_and_slo", "dlq_retention_hours_min") >= 336,
     "Set DLQ retention >= 14 days (336 hours) so multi-day incidents never lose payloads."),
    ("EVDLQ013", "error", "Isolate poison-pill deserialization errors without stalling partition head-of-line",
     lambda p: _get(p, "dlq_and_consumer", "poison_pill_quarantine_isolated") is True,
     "Wrap deserializers with immediate DLQ quarantine and offset commit progression."),
    ("EVDLQ014", "error", "Enforce rate-limited DLQ replay throttling to protect downstream databases",
     lambda p: _get(p, "replay_and_slo", "dlq_replay_rate_limit_enforced") is True,
     "Throttle DLQ redrive/replay workers with token buckets and circuit breakers."),
    ("EVDLQ015", "error", "Maintain p99 consumer lag SLO <= 30 seconds across Tier-0 event pipelines",
     lambda p: isinstance(_get(p, "replay_and_slo", "consumer_lag_slo_seconds_max"), (int, float)) and 0.5 <= _get(p, "replay_and_slo", "consumer_lag_slo_seconds_max") <= 30.0,
     "Autoscale consumer pods by lag-seconds and fail SLO breaches above 30s."),
    ("EVDLQ016", "error", "Mandate TLS 1.3 in-transit and KMS CMK encryption at rest on brokers & DLQs",
     lambda p: _get(p, "broker_and_producer", "kms_encryption_in_transit_and_rest") is True,
     "Encrypt Kafka brokers, SQS queues, and DLQ storage with customer-managed KMS keys."),
    ("EVDLQ017", "warning", "Require owner, env, cost_center, and runbook tags on all topics & queues",
     lambda p: _get(p, "replay_and_slo", "mandatory_event_ownership_tags") is True,
     "Enforce ownership and on-call runbook metadata in Terraform/IaC gates."),
    ("EVDLQ018", "warning", "Execute automated non-prod DLQ replay drills at least every 30 days",
     lambda p: isinstance(_get(p, "replay_and_slo", "automated_dlq_replay_drill_days_max"), int) and 1 <= _get(p, "replay_and_slo", "automated_dlq_replay_drill_days_max") <= 30,
     "Verify end-to-end DLQ inspection, schema mapping, and idempotent replay monthly."),
]


def audit_event_dlq_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    """Evaluate all 18 EVDLQ rules deterministically and return structured findings + OASIS SARIF 2.1.0."""
    findings: List[Dict[str, str]] = []
    error_count = 0
    warning_count = 0
    for rule_id, level, title, predicate, remediation in RULE_CATALOG:
        try:
            passed = bool(predicate(policy))
        except Exception:
            passed = False
        if not passed:
            findings.append({
                "rule_id": rule_id,
                "level": level,
                "title": title,
                "remediation": remediation,
            })
            if level == "error":
                error_count += 1
            else:
                warning_count += 1

    passed_count = len(RULE_CATALOG) - len(findings)
    score = round((passed_count / len(RULE_CATALOG)) * 100.0, 2)
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "laabe-event-driven-resilience-auditor",
                    "version": "2027.1.0",
                    "rules": [{"id": r[0], "shortDescription": {"text": r[2]}} for r in RULE_CATALOG],
                }
            },
            "results": [
                {
                    "ruleId": f["rule_id"],
                    "level": f["level"],
                    "message": {"text": f"{f['title']} — Remediation: {f['remediation']}"},
                }
                for f in findings
            ],
        }],
    }
    return {
        "passed": error_count == 0 and warning_count == 0,
        "score": score,
        "total_rules": len(RULE_CATALOG),
        "passed_rules": passed_count,
        "error_count": error_count,
        "warning_count": warning_count,
        "findings": findings,
        "sarif": sarif,
    }
