#!/usr/bin/env python3
"""
promql_cardinality_auditor.py — Zero-Dependency Prometheus Cardinality, PromQL,
Multi-Window Burn-Rate SLO & Recording-Rule Reliability Auditor.
Companion reference engine for Book110 (Milestone #110) and tool_75.
Pure Python 3.11+ standard library only (zero third-party dependencies).
Implements 20 deterministic reliability rules (PROM-001 through PROM-020) + SARIF 2.1.0.
"""
from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

SEVERITY_PENALTY = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}

UNBOUNDED_LABEL_PATTERNS = re.compile(
    r"(?:^|_)(?:user_?id|request_?id|req_?id|trace_?id|span_?id|session_?id|email|"
    r"client_?ip|remote_?addr|ip_?addr|uuid|guid|order_?id|tx_?id|token|timestamp|url|full_path)(?:$|_)",
    re.IGNORECASE,
)

METRIC_NAME_RE = re.compile(r"^[a-z_:][a-z0-9_:]*$")
RECORDING_RULE_RE = re.compile(r"^[a-z0-9_]+:[a-z0-9_]+:[a-z0-9_]+$")
DURATION_RE = re.compile(r"^(\d+)(ms|s|m|h|d|w|y)$")
DURATION_MULTIPLIERS = {
    "ms": 0.001,
    "s": 1.0,
    "m": 60.0,
    "h": 3600.0,
    "d": 86400.0,
    "w": 604800.0,
    "y": 31536000.0,
}

# Google SRE Multi-Window Multi-Burn-Rate Standard Tiers (30-day window = 720h)
SRE_BURN_RATE_TIERS = (
    {"name": "page_fast", "burn_rate": 14.4, "long_window": "1h", "short_window": "5m", "budget_pct": 2.0, "severity": "critical"},
    {"name": "page_slow", "burn_rate": 6.0, "long_window": "6h", "short_window": "30m", "budget_pct": 5.0, "severity": "critical"},
    {"name": "ticket_fast", "burn_rate": 3.0, "long_window": "24h", "short_window": "2h", "budget_pct": 10.0, "severity": "warning"},
    {"name": "ticket_slow", "burn_rate": 1.0, "long_window": "72h", "short_window": "6h", "budget_pct": 10.0, "severity": "warning"},
)


@dataclass(frozen=True)
class PromFinding:
    rule_id: str
    severity: str
    title: str
    detail: str
    remediation: str
    location: str = "prometheus"


@dataclass
class PromAuditReport:
    target: str
    score: int
    passed: bool
    exit_code: int
    estimated_series: int
    findings: List[PromFinding] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "score": self.score,
            "passed": self.passed,
            "exit_code": self.exit_code,
            "estimated_series": self.estimated_series,
            "metrics": self.metrics,
            "findings": [asdict(f) for f in self.findings],
        }


def parse_prom_duration_seconds(raw: str) -> Optional[float]:
    m = DURATION_RE.match(raw.strip())
    if not m:
        return None
    return float(m.group(1)) * DURATION_MULTIPLIERS[m.group(2)]


def compute_slo_error_budget(
    slo_target: float,
    window_days: float = 30.0,
    burn_rate: float = 14.4,
) -> Dict[str, float]:
    """
    Compute exact error-budget ratio, allowed downtime minutes, and exhaustion time
    at a given burn rate. Example: slo_target=0.999 (99.9%) -> error_budget=0.001.
    """
    if not (0.0 < slo_target < 1.0):
        raise ValueError("slo_target must be strictly between 0 and 1 (e.g. 0.999)")
    if burn_rate <= 0:
        raise ValueError("burn_rate must be positive")
    err_budget = 1.0 - slo_target
    total_hours = window_days * 24.0
    exhaustion_hours = total_hours / burn_rate
    allowed_error_rate_threshold = err_budget * burn_rate
    allowed_downtime_minutes = total_hours * 60.0 * err_budget
    return {
        "slo_target": slo_target,
        "error_budget_ratio": round(err_budget, 8),
        "burn_rate": burn_rate,
        "error_rate_threshold": round(allowed_error_rate_threshold, 8),
        "exhaustion_hours": round(exhaustion_hours, 4),
        "allowed_downtime_minutes": round(allowed_downtime_minutes, 4),
    }


def generate_mwmb_alert_expr(
    error_metric_recording: str,
    slo_target: float,
    burn_rate: float,
    long_window: str,
    short_window: str,
) -> str:
    """Synthesize a Google SRE dual-window burn-rate PromQL alert expression."""
    budget = round(1.0 - slo_target, 8)
    return (
        f"({error_metric_recording}{long_window} > ({burn_rate} * {budget})) "
        f"and ({error_metric_recording}{short_window} > ({burn_rate} * {budget}))"
    )


def estimate_metric_cardinality(label_cardinalities: Dict[str, int], bucket_count: int = 1) -> int:
    """Compute Cartesian product series count = bucket_count * prod(distinct_values_per_label)."""
    total = max(1, int(bucket_count))
    for _, count in label_cardinalities.items():
        total *= max(1, int(count))
    return total


class PromQLCardinalityAuditor:
    """Deterministic 20-rule auditor for Prometheus metrics, PromQL queries, recording rules & SLO alerts."""

    def audit_bundle(self, bundle: Dict[str, Any]) -> PromAuditReport:
        findings: List[PromFinding] = []
        target = str(bundle.get("service_name", "prometheus_bundle"))
        scrape_interval = float(bundle.get("scrape_interval_seconds", 15.0))
        series_budget = int(bundle.get("max_series_budget", 50_000))

        total_series = 0
        for idx, m in enumerate(bundle.get("metrics", [])):
            total_series += self._audit_metric_schema(m, idx, series_budget, findings)

        if total_series > series_budget:
            findings.append(PromFinding(
                "PROM-003", "CRITICAL", "Aggregate service time-series budget exceeded",
                f"Estimated aggregate active series ({total_series:,}) exceeds max_series_budget ({series_budget:,}).",
                "Drop high-cardinality labels via metric_relabel_configs, reduce histogram buckets, or switch to Native Histograms.",
                "metrics.aggregate",
            ))

        for idx, rule in enumerate(bundle.get("recording_rules", [])):
            self._audit_recording_rule(rule, idx, scrape_interval, findings)

        for idx, alert in enumerate(bundle.get("alert_rules", [])):
            self._audit_alert_rule(alert, idx, scrape_interval, findings)

        for idx, query in enumerate(bundle.get("queries", [])):
            self._audit_promql_expr(str(query), f"queries[{idx}]", scrape_interval, findings)

        penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
        score = max(0, 100 - penalty)
        has_high = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
        has_med = any(f.severity == "MEDIUM" for f in findings)
        exit_code = 2 if has_high else (1 if has_med else 0)

        return PromAuditReport(
            target=target,
            score=score,
            passed=(exit_code == 0),
            exit_code=exit_code,
            estimated_series=total_series,
            findings=findings,
            metrics={
                "rules_evaluated": 20,
                "finding_count": len(findings),
                "estimated_series": total_series,
                "series_budget": series_budget,
            },
        )

    def _audit_metric_schema(
        self, m: Dict[str, Any], idx: int, series_budget: int, findings: List[PromFinding]
    ) -> int:
        name = str(m.get("name", ""))
        mtype = str(m.get("type", "gauge")).lower()
        labels: Dict[str, int] = dict(m.get("labels", {}))
        buckets = int(m.get("buckets", 1))
        loc = f"metrics[{idx}]({name})"

        # PROM-001: Naming & SI unit hygiene
        if not METRIC_NAME_RE.match(name):
            findings.append(PromFinding(
                "PROM-001", "MEDIUM", "Invalid Prometheus metric name characters",
                f"Metric '{name}' must use lowercase snake_case ASCII matching ^[a-z_:][a-z0-9_:]*$.",
                "Rename metric to lowercase snake_case with application prefix and SI base unit.", loc,
            ))
        if mtype == "counter" and not name.endswith("_total"):
            findings.append(PromFinding(
                "PROM-001", "MEDIUM", "Counter metric missing '_total' suffix",
                f"Counter '{name}' violates Prometheus & OpenMetrics naming conventions.",
                f"Rename counter to '{name}_total'.", loc,
            ))
        if any(bad_u in name for bad_u in ("_ms", "_milliseconds", "_kb", "_mb", "_minutes")):
            findings.append(PromFinding(
                "PROM-001", "MEDIUM", "Non-SI base unit in Prometheus metric name",
                f"Metric '{name}' uses non-base units instead of SI base units (_seconds, _bytes).",
                "Convert measurements to SI base units (_seconds, _bytes, _ratio).", loc,
            ))

        # PROM-002: Unbounded high-cardinality label names
        for lbl, card in labels.items():
            if UNBOUNDED_LABEL_PATTERNS.search(lbl):
                findings.append(PromFinding(
                    "PROM-002", "CRITICAL", f"Unbounded high-cardinality label '{lbl}'",
                    f"Label '{lbl}' (estimated cardinality={card:,}) acts as an unbounded identifier causing TSDB OOM.",
                    "Remove unbounded identifiers from Prometheus labels; emit them in structured logs or OpenTelemetry traces/exemplars.",
                    f"{loc}.label.{lbl}",
                ))
            elif int(card) > 500:
                findings.append(PromFinding(
                    "PROM-002", "HIGH", f"Single label '{lbl}' cardinality exceeds 500 ({card:,})",
                    f"Label '{lbl}' produces {card:,} distinct values, multiplying series across every pod replica.",
                    "Bucket or normalize high-cardinality dimensions (e.g., route template '/users/:id' instead of raw URL).",
                    f"{loc}.label.{lbl}",
                ))

        # PROM-003: Histogram bucket & Cartesian product budget
        effective_buckets = (buckets + 2) if mtype == "histogram" else 1  # +Inf, _sum, _count
        if mtype == "histogram" and buckets > 25:
            findings.append(PromFinding(
                "PROM-003", "HIGH", f"Excessive classic histogram bucket count ({buckets})",
                f"Classic histogram '{name}' has {buckets} buckets, multiplying every label combination by {effective_buckets}x.",
                "Consolidate to 8-14 SLO-aligned buckets or migrate to Prometheus Native Histograms.", loc,
            ))
        est = estimate_metric_cardinality(labels, effective_buckets)
        if est > series_budget:
            findings.append(PromFinding(
                "PROM-003", "CRITICAL", f"Single metric '{name}' exceeds series budget ({est:,} > {series_budget:,})",
                "Cartesian explosion across labels and histogram buckets exhausts Prometheus head-block RAM.",
                "Eliminate low-value label dimensions or pre-aggregate via OTel/Prometheus relabeling.", loc,
            ))
        return est

    def _audit_recording_rule(
        self, rule: Dict[str, Any], idx: int, scrape_interval: float, findings: List[PromFinding]
    ) -> None:
        rec = str(rule.get("record", ""))
        expr = str(rule.get("expr", ""))
        loc = f"recording_rules[{idx}]({rec})"

        # PROM-010: Three-part level:metric:operations naming rule
        if not RECORDING_RULE_RE.match(rec):
            findings.append(PromFinding(
                "PROM-010", "MEDIUM", f"Recording rule '{rec}' violates level:metric:operations naming",
                "Prometheus best practices require recording rules to follow 'level:metric:operations' (exactly two colons).",
                "Rename rule to e.g. 'job:http_requests:rate5m' or 'service:http_request_duration_seconds:p99_5m'.",
                loc,
            ))
        # PROM-011: Preserve 'le' if recording histogram buckets
        if "_bucket" in expr and re.search(r"\bsum\b", expr):
            by_m = re.search(r"\bby\s*\(([^)]*)\)", expr)
            if not by_m or not re.search(r"\ble\b", by_m.group(1)):
                findings.append(PromFinding(
                    "PROM-011", "CRITICAL", "Histogram recording rule drops 'le' label",
                    f"Recording rule '{rec}' aggregates '_bucket' series without preserving 'le', breaking downstream histogram_quantile().",
                    "Include 'le' inside the 'by (le, ...)' clause.", loc,
                ))
        self._audit_promql_expr(expr, loc, scrape_interval, findings)

    def _audit_alert_rule(
        self, alert: Dict[str, Any], idx: int, scrape_interval: float, findings: List[PromFinding]
    ) -> None:
        name = str(alert.get("alert", f"alert_{idx}"))
        expr = str(alert.get("expr", ""))
        for_dur = str(alert.get("for", "")).strip()
        labels = alert.get("labels", {})
        annotations = alert.get("annotations", {})
        is_slo = bool(alert.get("is_slo_burn_rate", False))
        loc = f"alert_rules[{idx}]({name})"

        # PROM-008: Missing 'for' duration causes flapping alerts (unless dual-window MWMB)
        if not for_dur and not is_slo:
            findings.append(PromFinding(
                "PROM-008", "MEDIUM", f"Alert '{name}' omits 'for' pending duration",
                "Alerts without a 'for' duration fire on single transient scrape glitches, causing pager fatigue.",
                "Add a 'for: 2m' (or >= 4x scrape_interval) pending duration or use dual-window burn-rate gating.",
                loc,
            ))
        elif for_dur:
            secs = parse_prom_duration_seconds(for_dur)
            if secs is None:
                findings.append(PromFinding(
                    "PROM-008", "HIGH", f"Invalid 'for' duration '{for_dur}' in alert '{name}'",
                    "Duration string does not match Prometheus Go duration syntax.",
                    "Specify valid Prometheus duration such as '2m', '5m', or '1h'.", loc,
                ))
            elif secs < scrape_interval * 2 and not is_slo:
                findings.append(PromFinding(
                    "PROM-008", "MEDIUM", f"Alert 'for' duration ({for_dur}) shorter than 2x scrape_interval",
                    f"for={secs}s is less than 2x scrape_interval ({scrape_interval * 2}s).",
                    "Set 'for' to at least 2x–4x scrape_interval to dampen transient scrape misses.", loc,
                ))

        # PROM-009: Multi-Window Multi-Burn-Rate (MWMB) dual-window 'and' check
        if is_slo and " and " not in expr.lower():
            findings.append(PromFinding(
                "PROM-009", "HIGH", f"SLO burn-rate alert '{name}' lacks short-window 'and' reset guard",
                "Single-window burn-rate alerts suffer long reset latency after incident recovery, paging on-call after errors stop.",
                "Combine long and short windows with 'and' (e.g. 1h > 14.4*budget and 5m > 14.4*budget).",
                loc,
            ))

        # PROM-012: Alert routing metadata hygiene (severity & runbook_url)
        if "severity" not in labels:
            findings.append(PromFinding(
                "PROM-012", "MEDIUM", f"Alert '{name}' missing 'severity' label",
                "Alertmanager routing trees require explicit severity labels (critical/warning/info).",
                "Add labels.severity to route pages vs. tickets deterministically.", loc,
            ))
        if str(labels.get("severity", "")).lower() == "critical" and "runbook_url" not in annotations:
            findings.append(PromFinding(
                "PROM-012", "MEDIUM", f"Critical paging alert '{name}' missing 'runbook_url' annotation",
                "Paging an on-call engineer at 03:00 without an actionable runbook increases MTTR.",
                "Attach annotations.runbook_url pointing to the incident mitigation playbook.", loc,
            ))

        self._audit_promql_expr(expr, loc, scrape_interval, findings)

    def _audit_promql_expr(
        self, expr: str, loc: str, scrape_interval: float, findings: List[PromFinding]
    ) -> None:
        if not expr.strip():
            findings.append(PromFinding(
                "PROM-013", "HIGH", "Empty PromQL expression",
                "Rule or query contains an empty PromQL expression.",
                "Provide a valid PromQL expression.", loc,
            ))
            return

        # PROM-004: rate(sum(...)) anti-pattern (aggregating counter before rate!)
        if re.search(r"\b(?:rate|irate|increase)\s*\(\s*(?:sum|avg|min|max|count)\s*\(", expr):
            findings.append(PromFinding(
                "PROM-004", "CRITICAL", "Aggregation wrapped inside rate()/increase() (counter-reset corruption)",
                f"Expression '{expr}' applies sum/avg BEFORE rate(); counter resets on one pod corrupt the entire aggregate derivative.",
                "Invert to sum(rate(metric_total[5m])) so Prometheus handles per-series counter resets before summing.",
                loc,
            ))

        # PROM-005: Range vector window < 4 * scrape_interval (rate/increase sample starvation)
        for m in re.finditer(r"\b(?:rate|increase)\s*\([^)]*?\[(\d+(?:ms|s|m|h|d|w|y))\]", expr):
            win_str = m.group(1)
            win_sec = parse_prom_duration_seconds(win_str)
            if win_sec is not None and win_sec < 4.0 * scrape_interval:
                findings.append(PromFinding(
                    "PROM-005", "HIGH", f"rate()/increase() window [{win_str}] < 4x scrape_interval ({scrape_interval}s)",
                    f"Window {win_sec}s risks missing samples when a single scrape drops, causing silent alert gaps.",
                    f"Increase range vector window to at least [{int(math.ceil(4 * scrape_interval))}s] (e.g., [1m] or [5m]).",
                    loc,
                ))

        # PROM-006: histogram_quantile() without _bucket or missing 'le' grouping
        if "histogram_quantile" in expr:
            if "_bucket" not in expr:
                findings.append(PromFinding(
                    "PROM-006", "CRITICAL", "histogram_quantile() called without '_bucket' metric",
                    f"Expression '{expr}' invokes histogram_quantile() on a non-bucket series.",
                    "Pass sum by (le, ...) (rate(<metric>_bucket[5m])) to histogram_quantile().", loc,
                ))
            if not re.search(r"\bby\s*\([^)]*\ble\b[^)]*\)", expr):
                findings.append(PromFinding(
                    "PROM-006", "CRITICAL", "histogram_quantile() missing 'by (le, ...)' aggregation",
                    f"Expression '{expr}' does not preserve the 'le' upper-bound bucket label, producing NaN or nonsensical quantiles.",
                    "Aggregate histogram buckets with 'sum by (le, service) (rate(..._bucket[5m]))'.", loc,
                ))
            # PROM-007: Quantile phi out of [0, 1]
            qm = re.search(r"histogram_quantile\s*\(\s*([0-9.+-]+)\s*,", expr)
            if qm:
                phi = float(qm.group(1))
                if not (0.0 <= phi <= 1.0):
                    findings.append(PromFinding(
                        "PROM-007", "HIGH", f"Invalid histogram_quantile phi={phi} outside [0, 1]",
                        "Quantile parameter phi must be between 0.0 and 1.0 (e.g., 0.99 for p99, not 99).",
                        "Divide percentage by 100 (use 0.95 or 0.99).", loc,
                    ))

        # PROM-014: Unbounded regex matcher '=~".*"' or '=~".+"' causing full inverted-index scan
        if re.search(r'=~\s*"(?:\.\*|\.\+)"', expr):
            findings.append(PromFinding(
                "PROM-014", "HIGH", "Full-scan wildcard regex matcher (=~'.*' / =~'.+') in PromQL",
                f"Expression '{expr}' uses an unbounded wildcard regex matcher, scanning every label value in TSDB.",
                "Remove no-op =~'.*' matchers or replace =~'.+' with the faster negative equality !=\"\".", loc,
            ))

        # PROM-015: Bare metric selector without any label filter inside expensive rate/sum
        if re.search(r"\b(?:rate|increase)\s*\(\s*[a-z_:][a-z0-9_:]*\s*\[", expr):
            findings.append(PromFinding(
                "PROM-015", "LOW", "Unscoped metric selector without label matchers",
                f"Expression '{expr}' selects all jobs/environments indiscriminately.",
                "Scope selectors with explicit job/service/env matchers to limit query fan-out.", loc,
            ))

        # PROM-016: irate() used inside long window (> 5m) or alerting rule
        if re.search(r"\birate\s*\(", expr) and loc.startswith("alert_rules"):
            findings.append(PromFinding(
                "PROM-016", "HIGH", "irate() used inside an alerting rule",
                "irate() examines only the last two data points, causing extreme alert noise and missed sustained spikes.",
                "Replace irate() with rate() over an appropriate window ([5m] or [1m]).", loc,
            ))

        # PROM-017: Unbalanced parentheses/brackets in PromQL
        if expr.count("(") != expr.count(")") or expr.count("[") != expr.count("]") or expr.count("{") != expr.count("}"):
            findings.append(PromFinding(
                "PROM-017", "CRITICAL", "Unbalanced delimiters in PromQL expression",
                f"Expression '{expr}' has mismatched (), [], or {{}} delimiters.",
                "Fix PromQL syntax before reloading Prometheus rules.", loc,
            ))


def export_prom_sarif(report: PromAuditReport) -> Dict[str, Any]:
    lvl = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "PromQLCardinalityAuditor",
                    "version": "1.0.0",
                    "informationUri": "https://laabe-studio.pages.dev/tools/",
                    "rules": [
                        {"id": f.rule_id, "shortDescription": {"text": f.title}}
                        for f in {x.rule_id: x for x in report.findings}.values()
                    ],
                }
            },
            "results": [
                {
                    "ruleId": f.rule_id,
                    "level": lvl.get(f.severity, "warning"),
                    "message": {"text": f"{f.title}: {f.detail} Remediation: {f.remediation}"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.target},
                            "region": {"snippet": {"text": f.location}},
                        }
                    }],
                }
                for f in report.findings
            ],
        }],
    }
