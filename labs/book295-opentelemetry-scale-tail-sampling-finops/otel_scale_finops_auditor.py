#!/usr/bin/env python3
"""
Book295 Companion Lab -- Module 1: OpenTelemetry at Scale Static Auditor (OTL001-OTL018) & OASIS SARIF 2.1.0.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

SEVERITY_PENALTY = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}

RULES_META: dict[str, dict[str, str]] = {
    "OTL001": {"severity": "CRITICAL", "title": "Hardcoded Observability Vendor API Key or Token", "remediation": "Replace literal API keys/Bearer tokens with ${env:OTEL_BACKEND_TOKEN} injected via KMS or Workload Identity."},
    "OTL002": {"severity": "CRITICAL", "title": "Missing or Unbounded Collector memory_limiter Processor", "remediation": "Enable memory_limiter first in every pipeline with limit_mib (<= 80% container RAM) and spike_limit_mib."},
    "OTL003": {"severity": "CRITICAL", "title": "Unencrypted OTLP Transport (TLS Insecure or Plaintext HTTP)", "remediation": "Enforce TLS 1.3 (insecure: false) and https:// endpoints for all external OTLP exporters."},
    "OTL004": {"severity": "HIGH", "title": "Missing or Misconfigured batch Processor Envelope", "remediation": "Enable batch processor with send_batch_size between 256 and 65536 and timeout <= 30s."},
    "OTL005": {"severity": "HIGH", "title": "Missing tail_sampling Processor in Gateway Trace Pipeline", "remediation": "Deploy tail_sampling in the gateway collector tier to retain 100% errors/slow traces while sampling baseline traffic."},
    "OTL006": {"severity": "HIGH", "title": "Unsafe tail_sampling decision_wait or num_traces Ceiling", "remediation": "Set decision_wait between 2s and 60s and bound num_traces (1000..500000) to prevent collector OOM."},
    "OTL007": {"severity": "CRITICAL", "title": "Missing TraceID loadbalancing Exporter Before Tail-Sampling Tier", "remediation": "Configure loadbalancing exporter with routing_key: traceID so all spans of a trace reach the same gateway collector."},
    "OTL008": {"severity": "CRITICAL", "title": "Unbounded High-Cardinality Metric Label Exposed", "remediation": "Drop or hash user_id, request_id, trace_id, email, ip_address, uuid, and session_id from metric attributes."},
    "OTL009": {"severity": "HIGH", "title": "Missing or Excessive metric_cardinality_limit Ceiling", "remediation": "Set metric_cardinality_limit between 100 and 50000 active series per metric to prevent TSDB bill shock and OOM."},
    "OTL010": {"severity": "CRITICAL", "title": "Missing PII & Secret Redaction Processor", "remediation": "Enable redaction/transform processor with allow_all_keys: false and blocked_values patterns for PAN/SSN/JWT/API keys."},
    "OTL011": {"severity": "HIGH", "title": "Unbounded sending_queue or Missing retry_on_failure Backoff", "remediation": "Bound sending_queue queue_size (100..100000) with retry_on_failure enabled and exponential backoff."},
    "OTL012": {"severity": "MEDIUM", "title": "Uncompressed OTLP Export Payload (compression: none)", "remediation": "Set compression: zstd or gzip on OTLP exporters to cut network egress and cross-AZ spend by 65%-85%."},
    "OTL013": {"severity": "MEDIUM", "title": "Missing Span/Log Attribute Length Truncation Guard", "remediation": "Set max_attribute_length between 64 and 4096 bytes to block oversized JSON/stack-trace ingestion spikes."},
    "OTL014": {"severity": "HIGH", "title": "Verbose Debug/Logging Exporter Enabled in Production", "remediation": "Remove debug/logging exporters with verbosity: detailed from production pipelines to avoid stdout CPU storms."},
    "OTL015": {"severity": "MEDIUM", "title": "Missing Collector Health Check & Self-Telemetry Metrics", "remediation": "Enable health_check extension and collector internal telemetry.metrics to detect dropped spans/queue saturation."},
    "OTL016": {"severity": "MEDIUM", "title": "Missing Standard Resource Attributes (service.name / deployment.environment)", "remediation": "Enforce service.name and deployment.environment resource attributes for FinOps showback and incident triage."},
    "OTL017": {"severity": "HIGH", "title": "Missing Observability FinOps USD / Daily GB Budget Circuit Breaker", "remediation": "Configure otel_finops_monthly_usd_cap (>0) and max_ingest_gb_per_day (>0) to trigger automatic throttling before bill shock."},
    "OTL018": {"severity": "MEDIUM", "title": "Missing Hot/Cold Telemetry Retention Tiering Policy", "remediation": "Set hot_retention_days <= 90 and enable cold_archive_tier (object storage / Parquet) for compliant low-cost replay."},
}

SECRET_PATTERNS = [
    re.compile(r"(?:api_key|dd_api_key|otel_token|authorization)\s*[:=]\s*[\"']?(?:Bearer\s+|Basic\s+)?[A-Za-z0-9_\-]{16,}", re.I),
    re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xoxb-[A-Za-z0-9\-]{16,})\b"),
]
HIGH_CARDINALITY_KEYS = ("user_id", "request_id", "trace_id", "email", "ip_address", "session_id", "uuid")


@dataclass
class AuditFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    remediation: str


def _find_line(lines: list[str], pattern: str) -> int:
    rx = re.compile(pattern, re.I)
    for idx, ln in enumerate(lines, 1):
        if rx.search(ln):
            return idx
    return 1


def _extract_num(text: str, key: str) -> float | None:
    m = re.search(rf"(?m)^\s*{re.escape(key)}\s*[:=]\s*([0-9]+(?:\.[0-9]+)?)", text)
    return float(m.group(1)) if m else None


def _extract_bool(text: str, key: str) -> bool | None:
    m = re.search(rf"(?m)^\s*{re.escape(key)}\s*[:=]\s*(true|false)\b", text, re.I)
    if not m:
        return None
    return m.group(1).lower() == "true"


def _add(findings: list[AuditFinding], rule_id: str, msg: str, fp: str, line: int) -> None:
    meta = RULES_META[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            message=msg,
            file_path=fp,
            line=max(1, line),
            remediation=meta["remediation"],
        )
    )


def audit_otel_config(config_text: str, file_path: str = "otel-collector-gateway.yaml") -> list[AuditFinding]:
    """Run all 18 deterministic OTL001-OTL018 static rules against an OTel Collector / pipeline manifest."""
    findings: list[AuditFinding] = []
    lines = config_text.splitlines()
    low = config_text.lower()

    # OTL001: Hardcoded secrets
    for idx, ln in enumerate(lines, 1):
        if "${env:" in ln or "${kms" in ln.lower() or "vault:" in ln.lower():
            continue
        if any(rx.search(ln) for rx in SECRET_PATTERNS):
            _add(findings, "OTL001", f"Hardcoded observability secret/token detected on line {idx}.", file_path, idx)
            break

    # OTL002: memory_limiter
    lim_mib = _extract_num(config_text, "limit_mib")
    spike_mib = _extract_num(config_text, "spike_limit_mib")
    if "memory_limiter" not in low or lim_mib is None or lim_mib <= 0 or spike_mib is None or spike_mib <= 0 or spike_mib >= lim_mib:
        _add(findings, "OTL002", "memory_limiter processor missing or limit_mib/spike_limit_mib invalid.", file_path, _find_line(lines, r"memory_limiter|limit_mib"))

    # OTL003: TLS / plaintext HTTP OTLP export
    if re.search(r"insecure\s*[:=]\s*true", low) or re.search(r"endpoint\s*[:=]\s*[\"']?http://(?!localhost|127\.0\.0\.1)", low):
        _add(findings, "OTL003", "Unencrypted OTLP exporter detected (insecure: true or external http:// endpoint).", file_path, _find_line(lines, r"insecure|http://"))

    # OTL004: batch processor
    batch_sz = _extract_num(config_text, "send_batch_size")
    batch_to_m = re.search(r"(?m)^\s*batch_timeout_seconds\s*[:=]\s*([0-9]+(?:\.[0-9]+)?)", config_text)
    batch_to = float(batch_to_m.group(1)) if batch_to_m else None
    if "batch" not in low or batch_sz is None or not (256 <= batch_sz <= 65536) or (batch_to is not None and not (0.5 <= batch_to <= 30)):
        _add(findings, "OTL004", "batch processor missing or send_batch_size outside [256, 65536] / timeout > 30s.", file_path, _find_line(lines, r"batch|send_batch_size"))

    # OTL005: tail_sampling enabled
    tail_en = _extract_bool(config_text, "tail_sampling_enabled")
    if ("tail_sampling" not in low) or (tail_en is False):
        _add(findings, "OTL005", "Gateway trace pipeline lacks tail_sampling processor.", file_path, _find_line(lines, r"tail_sampling|traces"))

    # OTL006: decision_wait & num_traces
    dw = _extract_num(config_text, "decision_wait_seconds")
    nt = _extract_num(config_text, "num_traces")
    if dw is None or not (2 <= dw <= 60) or nt is None or not (1000 <= nt <= 500000):
        _add(findings, "OTL006", "tail_sampling decision_wait_seconds must be 2..60 and num_traces 1000..500000.", file_path, _find_line(lines, r"decision_wait|num_traces|tail_sampling"))

    # OTL007: loadbalancing routing_key: traceID
    if not ("loadbalancing" in low and re.search(r"routing_key\s*[:=]\s*[\"']?traceid[\"']?", low)):
        _add(findings, "OTL007", "Missing loadbalancing exporter with routing_key: traceID ahead of tail-sampling gateways.", file_path, _find_line(lines, r"loadbalancing|routing_key"))

    # OTL008: High-cardinality metric labels
    hc_block = ""
    m_ml = re.search(r"(?m)^\s*metric_allowed_labels\s*[:=]\s*(.+)$", config_text)
    if m_ml:
        hc_block = m_ml.group(1).lower()
    else:
        for ln in lines:
            if "metric" in ln.lower() and "label" in ln.lower():
                hc_block += " " + ln.lower()
    bad_labels = [k for k in HIGH_CARDINALITY_KEYS if re.search(rf"\b{k}\b", hc_block)]
    if bad_labels:
        _add(findings, "OTL008", f"High-cardinality metric labels exposed: {', '.join(bad_labels)}.", file_path, _find_line(lines, r"metric_allowed_labels|user_id|request_id|trace_id"))

    # OTL009: metric_cardinality_limit
    card_lim = _extract_num(config_text, "metric_cardinality_limit")
    if card_lim is None or not (100 <= card_lim <= 50000):
        _add(findings, "OTL009", "metric_cardinality_limit missing or outside safe range [100, 50000].", file_path, _find_line(lines, r"cardinality"))

    # OTL010: PII redaction
    pii_en = _extract_bool(config_text, "pii_redaction_enabled")
    allow_all = _extract_bool(config_text, "allow_all_keys")
    if pii_en is not True or allow_all is True:
        _add(findings, "OTL010", "PII redaction processor disabled or allow_all_keys=true permits unredacted sensitive fields.", file_path, _find_line(lines, r"pii_redaction|allow_all_keys|redaction"))

    # OTL011: sending_queue & retry_on_failure
    q_sz = _extract_num(config_text, "queue_size")
    retry_en = _extract_bool(config_text, "retry_on_failure")
    if q_sz is None or not (100 <= q_sz <= 100000) or retry_en is not True:
        _add(findings, "OTL011", "sending_queue queue_size outside [100, 100000] or retry_on_failure disabled.", file_path, _find_line(lines, r"queue_size|retry_on_failure"))

    # OTL012: OTLP compression
    m_comp = re.search(r"(?m)^\s*compression\s*[:=]\s*[\"']?(zstd|gzip|none|snappy)[\"']?", low)
    if not m_comp or m_comp.group(1) == "none":
        _add(findings, "OTL012", "OTLP exporter compression missing or set to none (use zstd or gzip).", file_path, _find_line(lines, r"compression"))

    # OTL013: max_attribute_length
    attr_len = _extract_num(config_text, "max_attribute_length")
    if attr_len is None or not (64 <= attr_len <= 4096):
        _add(findings, "OTL013", "max_attribute_length missing or outside safe [64, 4096] byte ceiling.", file_path, _find_line(lines, r"max_attribute_length"))

    # OTL014: debug/logging verbosity detailed in prod
    if re.search(r"verbosity\s*[:=]\s*[\"']?detailed[\"']?", low) or re.search(r"debug_exporter_enabled\s*[:=]\s*true", low):
        _add(findings, "OTL014", "Verbose debug/logging exporter enabled in production collector pipeline.", file_path, _find_line(lines, r"verbosity|debug_exporter"))

    # OTL015: health_check & internal telemetry
    hc_en = _extract_bool(config_text, "health_check_enabled")
    st_en = _extract_bool(config_text, "self_telemetry_enabled")
    if hc_en is not True or st_en is not True:
        _add(findings, "OTL015", "Collector health_check_enabled or self_telemetry_enabled missing/false.", file_path, _find_line(lines, r"health_check|self_telemetry"))

    # OTL016: required resource attributes
    if not ("service.name" in low and "deployment.environment" in low):
        _add(findings, "OTL016", "Required resource attributes service.name and deployment.environment missing.", file_path, _find_line(lines, r"service\.name|resource"))

    # OTL017: FinOps budget & daily GB circuit breaker
    usd_cap = _extract_num(config_text, "otel_finops_monthly_usd_cap")
    gb_cap = _extract_num(config_text, "max_ingest_gb_per_day")
    if usd_cap is None or usd_cap <= 0 or gb_cap is None or gb_cap <= 0:
        _add(findings, "OTL017", "Observability FinOps monthly USD cap or max_ingest_gb_per_day breaker missing.", file_path, _find_line(lines, r"finops|ingest_gb"))

    # OTL018: Hot/cold retention tiering
    hot_days = _extract_num(config_text, "hot_retention_days")
    cold_en = _extract_bool(config_text, "cold_archive_tier")
    if hot_days is None or not (1 <= hot_days <= 90) or cold_en is not True:
        _add(findings, "OTL018", "Hot retention exceeds 90 days or cold_archive_tier is disabled.", file_path, _find_line(lines, r"retention|cold_archive"))

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 2)
    score = max(0, 100 - penalty)
    if score >= 95 and counts["CRITICAL"] == 0:
        grade = "A"
    elif score >= 85 and counts["CRITICAL"] == 0:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    release_blocked = counts["CRITICAL"] > 0 or counts["HIGH"] > 0 or score < 85
    return {
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "severity_counts": counts,
        "release_blocked": release_blocked,
    }


def export_sarif_210(findings: list[AuditFinding], target_uri: str = "otel-collector-gateway.yaml") -> dict[str, Any]:
    rules = []
    for rid, meta in sorted(RULES_META.items()):
        rules.append(
            {
                "id": rid,
                "name": meta["title"],
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": SARIF_LEVEL[meta["severity"]]},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path or target_uri},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "properties": {"severity": f.severity, "remediation": f.remediation},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-otel-scale-finops-auditor",
                        "version": "2.19.0",
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def hardened_reference_config() -> str:
    return """# Hardened 2027 OpenTelemetry Gateway Collector Manifest (OTL001-OTL018 PASS)
endpoint: https://otlp.observability.internal:4317
api_key: ${env:OTEL_BACKEND_TOKEN}
insecure: false
compression: zstd
memory_limiter: true
limit_mib: 4096
spike_limit_mib: 1024
batch: true
send_batch_size: 4096
batch_timeout_seconds: 5
loadbalancing: true
routing_key: traceID
tail_sampling: true
tail_sampling_enabled: true
decision_wait_seconds: 10
num_traces: 100000
metric_allowed_labels: [service, env, region, http_route, status_class]
metric_cardinality_limit: 5000
pii_redaction_enabled: true
allow_all_keys: false
queue_size: 10000
retry_on_failure: true
max_attribute_length: 1024
debug_exporter_enabled: false
verbosity: normal
health_check_enabled: true
self_telemetry_enabled: true
resource_attributes: [service.name, deployment.environment, k8s.cluster.name]
otel_finops_monthly_usd_cap: 15000
max_ingest_gb_per_day: 500
hot_retention_days: 30
cold_archive_tier: true
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Book295 OpenTelemetry Scale & FinOps Static Auditor (OTL001-OTL018)")
    parser.add_argument("--config", help="Path to collector manifest file")
    parser.add_argument("--demo-hardened", action="store_true", help="Run against built-in hardened reference config")
    parser.add_argument("--format", choices=["summary", "json", "sarif"], default="summary")
    args = parser.parse_args()

    if args.demo_hardened or not args.config:
        cfg = hardened_reference_config()
        fp = "reference/otel-collector-gateway.yaml"
    else:
        fp = args.config
        cfg = Path(fp).read_text(encoding="utf-8")

    findings = audit_otel_config(cfg, fp)
    scorecard = compute_readiness_score(findings)
    if args.format == "sarif":
        print(json.dumps(export_sarif_210(findings, fp), indent=2))
    elif args.format == "json":
        print(json.dumps({"scorecard": scorecard, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(f"OTel Scale Audit: score={scorecard['score']} grade={scorecard['grade']} findings={scorecard['total_findings']} blocked={scorecard['release_blocked']}")
    sys.exit(1 if scorecard["release_blocked"] else 0)


if __name__ == "__main__":
    main()
