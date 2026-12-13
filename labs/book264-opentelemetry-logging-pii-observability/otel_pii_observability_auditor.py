#!/usr/bin/env python3
"""
Book264 Lab Module 1: Static OpenTelemetry, Structured Logging & PII-Safety Auditor (OTEL001-OTEL018).
Zero third-party dependencies (Python 3.11+ stdlib only). Exports JSON & OASIS SARIF 2.1.0 reports.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AuditRule:
    rule_id: str
    severity: str
    category: str
    title: str
    remediation: str


RULES: dict[str, AuditRule] = {
    "OTEL001": AuditRule(
        "OTEL001",
        "CRITICAL",
        "Transport",
        "Insecure OTLP exporter configured (tls.insecure=True or plaintext http://)",
        "Enforce TLS 1.3 (tls.insecure=False) and https:// or grpc+tls endpoints on all OTLP exporters.",
    ),
    "OTEL002": AuditRule(
        "OTEL002",
        "CRITICAL",
        "Reliability",
        "OpenTelemetry Collector pipeline missing memory_limiter as first processor",
        "Place memory_limiter as the first processor in every Collector pipeline to prevent OOM kills.",
    ),
    "OTEL003": AuditRule(
        "OTEL003",
        "HIGH",
        "Performance",
        "Collector pipeline missing batch processor before exporters",
        "Enable the batch processor to coalesce spans/logs/metrics and protect downstream backends.",
    ),
    "OTEL004": AuditRule(
        "OTEL004",
        "CRITICAL",
        "Security",
        "Hardcoded OTLP bearer token or vendor API key in Collector config",
        "Inject exporter credentials via environment variables (e.g., ${env:OTLP_API_KEY}) or mounted secrets.",
    ),
    "OTEL005": AuditRule(
        "OTEL005",
        "CRITICAL",
        "Privacy",
        "PII redaction / attribute scrubbing processor missing from telemetry pipeline",
        "Add a redaction/transform processor at the Collector and SDK edge to scrub emails, SSNs, PANs, and tokens.",
    ),
    "OTEL006": AuditRule(
        "OTEL006",
        "CRITICAL",
        "Privacy",
        "Raw HTTP request/response bodies or Authorization headers logged in telemetry",
        "Disable full body capture by default and strip Authorization, Cookie, and X-Api-Key headers.",
    ),
    "OTEL007": AuditRule(
        "OTEL007",
        "HIGH",
        "Logging",
        "Unstructured plaintext logging enabled instead of structured JSON",
        "Emit single-line UTC ISO-8601 structured JSON logs with standard severity, service, and event fields.",
    ),
    "OTEL008": AuditRule(
        "OTEL008",
        "HIGH",
        "Correlation",
        "Structured logs missing W3C trace_id and span_id correlation injection",
        "Inject active W3C trace_id and span_id automatically into every log record for zero-friction pivot.",
    ),
    "OTEL009": AuditRule(
        "OTEL009",
        "HIGH",
        "Propagation",
        "W3C TraceContext (traceparent/tracestate) propagation disabled",
        "Standardize on W3C TraceContext across HTTP, gRPC, and async message queues.",
    ),
    "OTEL010": AuditRule(
        "OTEL010",
        "HIGH",
        "Cardinality",
        "Unbounded high-cardinality attribute (user_id, email, request_id, raw_url) used in metric labels",
        "Restrict metric labels to low-cardinality enums (route template, status class, region) and cap series count.",
    ),
    "OTEL011": AuditRule(
        "OTEL011",
        "HIGH",
        "FinOps",
        "Naive 100% head sampling on high-volume production traffic without tail sampling",
        "Configure tail-based sampling keeping 100% of error/P99 traces and 1%-5% of healthy baseline traces.",
    ),
    "OTEL012": AuditRule(
        "OTEL012",
        "MEDIUM",
        "Metadata",
        "Missing mandatory OTel resource attributes (service.name, service.version, deployment.environment)",
        "Attach service.name, service.version, and deployment.environment to every SDK resource.",
    ),
    "OTEL013": AuditRule(
        "OTEL013",
        "MEDIUM",
        "FinOps",
        "Production log level set to DEBUG/TRACE causing ingestion cost explosion",
        "Default production log level to INFO/WARN and drop noisy /healthz and /metrics probe spans.",
    ),
    "OTEL014": AuditRule(
        "OTEL014",
        "MEDIUM",
        "Reliability",
        "Exporter retry/sending_queue disabled or unbounded without backpressure cap",
        "Enable bounded sending_queue with retry_on_failure and drop-on-overload protection.",
    ),
    "OTEL015": AuditRule(
        "OTEL015",
        "HIGH",
        "Privacy",
        "SQL query attributes record raw bind parameters instead of parameterized templates",
        "Sanitize db.statement attributes so literal PII values are stripped before span export.",
    ),
    "OTEL016": AuditRule(
        "OTEL016",
        "MEDIUM",
        "Compliance",
        "Missing log/trace retention TTL policy (unbounded PII risk & storage cost)",
        "Define explicit retention_days TTL caps (e.g., 30d hot logs, 14d traces) aligned with compliance.",
    ),
    "OTEL017": AuditRule(
        "OTEL017",
        "MEDIUM",
        "FinOps",
        "Health-check and readiness probe endpoints not filtered from trace ingestion",
        "Drop /healthz, /readyz, and /livez spans at the Collector filter processor.",
    ),
    "OTEL018": AuditRule(
        "OTEL018",
        "HIGH",
        "Security",
        "Collector receiver bound to 0.0.0.0 without mTLS or bearer authentication extension",
        "Bind local agent receivers to 127.0.0.1 or enforce mTLS/bearerauth on network-exposed gateways.",
    ),
}

HIGH_CARDINALITY_LABELS = frozenset({"user_id", "customer_id", "email", "request_id", "trace_id", "raw_url", "ip_address", "session_id"})
SEVERITY_PENALTY = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


@dataclass
class AuditFinding:
    rule_id: str
    severity: str
    category: str
    title: str
    message: str
    file_path: str
    line: int
    remediation: str


def _find_line(text: str, pattern: str) -> int:
    m = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
    if not m:
        return 1
    return text.count("\n", 0, m.start()) + 1


def audit_otel_config(cfg: dict[str, Any], source_name: str = "otel_collector.json") -> list[AuditFinding]:
    findings: list[AuditFinding] = []

    def add(rule_id: str, msg: str, line: int = 1) -> None:
        r = RULES[rule_id]
        findings.append(
            AuditFinding(
                rule_id=r.rule_id,
                severity=r.severity,
                category=r.category,
                title=r.title,
                message=msg,
                file_path=source_name,
                line=line,
                remediation=r.remediation,
            )
        )

    exporter = cfg.get("exporter", {})
    endpoint = str(exporter.get("endpoint", ""))
    if exporter.get("tls_insecure", False) or endpoint.startswith("http://"):
        add("OTEL001", f"Insecure OTLP exporter transport detected (endpoint={endpoint!r}, tls_insecure={exporter.get('tls_insecure')}).")

    processors = list(cfg.get("processors", []))
    if not processors or processors[0] != "memory_limiter":
        add("OTEL002", f"Collector processors={processors!r} must place 'memory_limiter' first.")

    if "batch" not in processors:
        add("OTEL003", "Collector processors list is missing 'batch' processor.")

    raw_json = json.dumps(cfg)
    if re.search(r"(Bearer\s+[A-Za-z0-9._-]{20,}|ddapi_[A-Za-z0-9]{16,}|otel_live_[A-Za-z0-9]{16,})", raw_json):
        add("OTEL004", "Hardcoded telemetry exporter credential detected in configuration.")

    if not cfg.get("pii_redaction_processor", False) and "redaction" not in processors:
        add("OTEL005", "No PII redaction processor configured in Collector pipeline.")

    if cfg.get("log_raw_bodies", False) or cfg.get("capture_auth_headers", False):
        add("OTEL006", "Unsafe capture of raw HTTP bodies or Authorization/Cookie headers enabled.")

    if str(cfg.get("log_format", "")).lower() != "json":
        add("OTEL007", f"log_format={cfg.get('log_format')!r} is not structured 'json'.")

    if not cfg.get("inject_trace_context_in_logs", False):
        add("OTEL008", "Structured log records do not inject W3C trace_id/span_id correlation fields.")

    if str(cfg.get("propagator", "")).lower() != "tracecontext":
        add("OTEL009", f"propagator={cfg.get('propagator')!r}; standardize on W3C 'tracecontext'.")

    metric_labels = {str(x).lower() for x in cfg.get("metric_labels", [])}
    bad_labels = sorted(metric_labels & HIGH_CARDINALITY_LABELS)
    if bad_labels:
        add("OTEL010", f"High-cardinality metric labels detected: {bad_labels}.")

    sampling = cfg.get("sampling", {})
    if sampling.get("mode") == "head" and float(sampling.get("ratio", 1.0)) >= 1.0 and cfg.get("environment") == "production":
        add("OTEL011", "Production uses 100% head sampling without tail-based sampling cost controls.")

    res_attrs = cfg.get("resource_attributes", {})
    missing_attrs = [k for k in ("service.name", "service.version", "deployment.environment") if not res_attrs.get(k)]
    if missing_attrs:
        add("OTEL012", f"Missing required OTel resource attributes: {missing_attrs}.")

    if cfg.get("environment") == "production" and str(cfg.get("log_level", "INFO")).upper() in ("DEBUG", "TRACE"):
        add("OTEL013", f"Production log_level={cfg.get('log_level')!r} risks runaway ingestion bills.")

    queue_cfg = exporter.get("sending_queue", {})
    if not queue_cfg.get("enabled", False) or not isinstance(queue_cfg.get("queue_size"), int) or queue_cfg.get("queue_size", 0) <= 0:
        add("OTEL014", "Exporter sending_queue is disabled or missing a bounded positive queue_size.")

    if cfg.get("record_raw_sql_literals", False):
        add("OTEL015", "record_raw_sql_literals=True risks leaking customer PII in db.statement spans.")

    ret_days = cfg.get("retention_days")
    if not isinstance(ret_days, int) or ret_days <= 0 or ret_days > 365:
        add("OTEL016", f"Invalid or unbounded retention_days={ret_days!r}; set explicit 1..365 day TTL.")

    if not cfg.get("drop_healthcheck_spans", False):
        add("OTEL017", "Healthcheck/readiness spans are not filtered out before backend ingestion.")

    receiver = cfg.get("receiver", {})
    bind_addr = str(receiver.get("bind_address", "127.0.0.1"))
    if bind_addr.startswith("0.0.0.0") and not receiver.get("auth_enabled", False):
        add("OTEL018", "Collector receiver bound to 0.0.0.0 without mTLS or bearer auth enabled.")

    return findings


def audit_collector_yaml_text(yaml_text: str, source_name: str = "collector.yaml") -> list[AuditFinding]:
    findings: list[AuditFinding] = []

    def add(rule_id: str, msg: str, pattern: str) -> None:
        r = RULES[rule_id]
        findings.append(
            AuditFinding(
                rule_id=r.rule_id,
                severity=r.severity,
                category=r.category,
                title=r.title,
                message=msg,
                file_path=source_name,
                line=_find_line(yaml_text, pattern),
                remediation=r.remediation,
            )
        )

    if re.search(r"insecure\s*:\s*true", yaml_text, re.IGNORECASE):
        add("OTEL001", "YAML sets tls insecure: true on OTLP exporter.", r"insecure\s*:\s*true")
    if "memory_limiter" not in yaml_text:
        add("OTEL002", "YAML Collector config does not reference memory_limiter processor.", r"processors")
    if "batch" not in yaml_text:
        add("OTEL003", "YAML Collector config does not reference batch processor.", r"processors")
    if re.search(r"(Bearer\s+[A-Za-z0-9._-]{20,}|ddapi_[A-Za-z0-9]{16,}|otel_live_[A-Za-z0-9]{16,})", yaml_text):
        add("OTEL004", "Hardcoded telemetry credential literal found in YAML.", r"(Bearer\s+|ddapi_|otel_live_)")
    if "redaction" not in yaml_text and "transform" not in yaml_text:
        add("OTEL005", "No redaction/transform PII processor referenced in Collector YAML.", r"processors")
    if re.search(r"0\.0\.0\.0:(4317|4318)", yaml_text) and not re.search(r"(bearerauth|authenticator|client_ca_file|\bauth\s*:)", yaml_text, re.IGNORECASE):
        add("OTEL018", "Receiver binds to 0.0.0.0:4317/4318 without mTLS or auth extension.", r"0\.0\.0\.0:")
    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 2) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 90 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "severity_counts": counts,
        "release_blocked": counts["CRITICAL"] > 0 or counts["HIGH"] > 0,
    }


def export_sarif(findings: list[AuditFinding], tool_version: str = "2.11.0") -> dict[str, Any]:
    rules_meta = [
        {
            "id": r.rule_id,
            "name": r.rule_id,
            "shortDescription": {"text": r.title},
            "help": {"text": r.remediation},
            "properties": {"category": r.category, "severity": r.severity},
        }
        for r in RULES.values()
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.message} Remediation: {f.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path},
                        "region": {"startLine": max(1, f.line)},
                    }
                }
            ],
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-otel-pii-observability-auditor",
                        "version": tool_version,
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Book264 OpenTelemetry & PII-Safe Observability Auditor (OTEL001-OTEL018)")
    parser.add_argument("--list-rules", action="store_true", help="List all 18 rules as JSON")
    parser.add_argument("--config", type=str, help="Path to JSON OTel pipeline config")
    parser.add_argument("--yaml", type=str, help="Path to Collector YAML file")
    parser.add_argument("--format", choices=["json", "sarif"], default="json", help="Output format")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES.values()], indent=2))
        return 0

    findings: list[AuditFinding] = []
    if args.config:
        p = Path(args.config)
        findings.extend(audit_otel_config(json.loads(p.read_text(encoding="utf-8")), source_name=p.name))
    if args.yaml:
        p = Path(args.yaml)
        findings.extend(audit_collector_yaml_text(p.read_text(encoding="utf-8"), source_name=p.name))

    if args.format == "sarif":
        print(json.dumps(export_sarif(findings), indent=2))
    else:
        print(json.dumps({"summary": compute_readiness_score(findings), "findings": [asdict(f) for f in findings]}, indent=2))
    return 1 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
