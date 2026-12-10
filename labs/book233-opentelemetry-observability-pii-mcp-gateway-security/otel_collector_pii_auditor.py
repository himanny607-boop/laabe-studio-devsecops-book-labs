#!/usr/bin/env python3
"""OpenTelemetry Collector & Observability PII Vault Static Auditor (Pillar I).

Deterministic, zero-dependency Python 3 standard-library auditor covering
15 security and privacy rules (OTEL-001..OTEL-015), an OTLP JSON span/log
PII scanner with Luhn credit-card validation, and a metric cardinality risk
assessor.

Ecosystem alignment:
- LS-139: OpenTelemetry & Observability PII Vault Guard Pro ($99, OTEL001-OTEL028)
- tool_309: tool_309_opentelemetry_collector_span_pii_redaction_linter.html
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

SEVERITY_ORDER: Dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: str
    category: str
    cwe: str
    compliance: str
    ls_mapping: str
    remediation: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    pillar: str = "OTEL"
    cwe: str = ""
    compliance: str = ""
    ls_mapping: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


OTEL_RULES: Dict[str, RuleMeta] = {
    "OTEL-001": RuleMeta(
        rule_id="OTEL-001",
        title="OTLP receiver exposed on 0.0.0.0 without TLS encryption",
        severity="CRITICAL",
        category="Transport Security",
        cwe="CWE-319",
        compliance="SOC2-CC6.7 / HIPAA-164.312(e) / GDPR-Art.32",
        ls_mapping="LS-139:OTEL001",
        remediation="Configure TLS with cert_file, key_file, and client_ca_file (mTLS) on OTLP receivers or bind strictly to 127.0.0.1.",
    ),
    "OTEL-002": RuleMeta(
        rule_id="OTEL-002",
        title="OTLP receiver lacks authentication extension",
        severity="HIGH",
        category="Access Control",
        cwe="CWE-306",
        compliance="SOC2-CC6.1 / NIST-800-207",
        ls_mapping="LS-139:OTEL003",
        remediation="Attach a bearer token, OIDC, or mTLS authenticator extension via auth.authenticator on all network-exposed OTLP receivers.",
    ),
    "OTEL-003": RuleMeta(
        rule_id="OTEL-003",
        title="OTLP exporter transmits telemetry in plaintext",
        severity="CRITICAL",
        category="Transport Security",
        cwe="CWE-319",
        compliance="SOC2-CC6.7 / HIPAA-164.312(e) / GDPR-Art.32",
        ls_mapping="LS-139:OTEL005",
        remediation="Set tls.insecure: false, enforce https:// endpoints, and pin trusted CA bundles on all OTLP exporters.",
    ),
    "OTEL-004": RuleMeta(
        rule_id="OTEL-004",
        title="Active traces or logs pipeline missing PII redaction processor",
        severity="CRITICAL",
        category="PII Governance",
        cwe="CWE-359",
        compliance="GDPR-Art.25 / HIPAA-164.514 / SOC2-P4.2",
        ls_mapping="LS-139:OTEL007",
        remediation="Insert a redaction or OTTL transform processor before batch/exporters in every traces and logs pipeline.",
    ),
    "OTEL-005": RuleMeta(
        rule_id="OTEL-005",
        title="Redaction processor allows all keys or omits sensitive value scrubbing",
        severity="HIGH",
        category="PII Governance",
        cwe="CWE-200",
        compliance="GDPR-Art.25 / PCI-DSS-3.5 / HIPAA-164.514",
        ls_mapping="LS-139:OTEL009",
        remediation="Set allow_all_keys: false, define a strict allowed_keys allowlist, and populate blocked_values regex patterns for PII/secrets.",
    ),
    "OTEL-006": RuleMeta(
        rule_id="OTEL-006",
        title="Verbose debug or logging exporter enabled in production pipeline",
        severity="HIGH",
        category="Information Exposure",
        cwe="CWE-532",
        compliance="SOC2-CC6.1 / GDPR-Art.32",
        ls_mapping="LS-139:OTEL011",
        remediation="Remove debug/logging exporters with verbosity: detailed from production pipelines or restrict verbosity to basic.",
    ),
    "OTEL-007": RuleMeta(
        rule_id="OTEL-007",
        title="Pipeline missing memory_limiter processor as first stage",
        severity="HIGH",
        category="Availability & Resilience",
        cwe="CWE-770",
        compliance="SOC2-A1.2 / NIST-CSF-PR.PT",
        ls_mapping="LS-139:OTEL013",
        remediation="Place memory_limiter as the very first processor in traces, logs, and metrics pipelines to prevent OOM drops.",
    ),
    "OTEL-008": RuleMeta(
        rule_id="OTEL-008",
        title="Missing batch processor or unbounded exporter sending queue",
        severity="MEDIUM",
        category="Availability & FinOps",
        cwe="CWE-400",
        compliance="SOC2-A1.2",
        ls_mapping="LS-139:OTEL015",
        remediation="Enable the batch processor and bound sending_queue.queue_size (<= 5000) and send_batch_max_size (<= 8192).",
    ),
    "OTEL-009": RuleMeta(
        rule_id="OTEL-009",
        title="Unbounded high-cardinality attribute promoted to metrics or spans",
        severity="HIGH",
        category="Cardinality & FinOps",
        cwe="CWE-400",
        compliance="SOC2-A1.2 / FinOps-Guardrail",
        ls_mapping="LS-139:OTEL017",
        remediation="Drop or hash high-cardinality attributes (user_id, session_id, email, full_url, request_id) before metric aggregation.",
    ),
    "OTEL-010": RuleMeta(
        rule_id="OTEL-010",
        title="Hardcoded API key, bearer token, or secret in Collector configuration",
        severity="CRITICAL",
        category="Secrets Management",
        cwe="CWE-798",
        compliance="SOC2-CC6.1 / PCI-DSS-8.6",
        ls_mapping="LS-139:OTEL019",
        remediation="Replace inline secrets in exporter headers or URLs with ${env:VAR_NAME} or external secret-provider references.",
    ),
    "OTEL-011": RuleMeta(
        rule_id="OTEL-011",
        title="Wildcard CORS origin permitted on OTLP HTTP receiver",
        severity="HIGH",
        category="Telemetry Integrity",
        cwe="CWE-942",
        compliance="SOC2-CC6.6 / OWASP-API8",
        ls_mapping="LS-139:OTEL021",
        remediation="Replace cors.allowed_origins wildcard '*' with an explicit list of trusted application origins.",
    ),
    "OTEL-012": RuleMeta(
        rule_id="OTEL-012",
        title="Diagnostic extension (pprof/zpages/health_check) exposed on 0.0.0.0",
        severity="MEDIUM",
        category="Attack Surface",
        cwe="CWE-200",
        compliance="SOC2-CC6.6 / CIS-K8s",
        ls_mapping="LS-139:OTEL023",
        remediation="Bind pprof and zpages strictly to 127.0.0.1 or disable them entirely in production Collector builds.",
    ),
    "OTEL-013": RuleMeta(
        rule_id="OTEL-013",
        title="Collector Kubernetes workload runs privileged, as root, or mounts hostPath writable",
        severity="HIGH",
        category="Workload Hardening",
        cwe="CWE-250",
        compliance="CIS-K8s-5.2 / SOC2-CC6.1",
        ls_mapping="LS-139:OTEL025",
        remediation="Set runAsNonRoot: true, privileged: false, allowPrivilegeEscalation: false, and mount host log volumes readOnly: true.",
    ),
    "OTEL-014": RuleMeta(
        rule_id="OTEL-014",
        title="filelog receiver lacks exclusion filters for sensitive system or secret paths",
        severity="MEDIUM",
        category="Scope Isolation",
        cwe="CWE-532",
        compliance="SOC2-CC6.1 / GDPR-Art.5",
        ls_mapping="LS-139:OTEL027",
        remediation="Configure explicit exclude paths in filelog receiver to skip kube-system, audit, vault, and secret-bearing logs.",
    ),
    "OTEL-015": RuleMeta(
        rule_id="OTEL-015",
        title="Unencrypted file_storage queue or unsafe tail_sampling drops security spans",
        severity="HIGH",
        category="Data Persistence & Integrity",
        cwe="CWE-311",
        compliance="HIPAA-164.312(a) / SOC2-CC7.2",
        ls_mapping="LS-139:OTEL028",
        remediation="Use encrypted persistent volumes for file_storage and add explicit always_sample policies for security/error spans in tail_sampling.",
    ),
}


HIGH_CARDINALITY_KEYS = {
    "user_id",
    "user.id",
    "session_id",
    "session.id",
    "request_id",
    "http.request_id",
    "trace_id",
    "email",
    "user.email",
    "enduser.id",
    "client.address",
    "ip_address",
    "full_url",
    "url.full",
    "http.url",
    "db.statement",
    "sql_query",
    "phone",
    "ssn",
    "credit_card",
    "jwt",
}

_PII_PATTERNS: List[Tuple[str, str, re.Pattern[str]]] = [
    ("SSN", "CRITICAL", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("EMAIL", "MEDIUM", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("JWT", "CRITICAL", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("AWS_ACCESS_KEY", "CRITICAL", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("API_KEY_SK", "CRITICAL", re.compile(r"\bsk-(?:live|test|proj|ant)?[A-Za-z0-9_-]{16,}\b")),
    ("BEARER_TOKEN", "CRITICAL", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("PRIVATE_KEY", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("US_PHONE", "LOW", re.compile(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")),
]

_PAN_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def _luhn_valid(number_str: str) -> bool:
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def _mask_snippet(value: str) -> str:
    if len(value) <= 8:
        return "***REDACTED***"
    return f"{value[:4]}...{value[-2:]}"


def _walk_json_strings(obj: Any, path: str = "$") -> Iterable[Tuple[str, str]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_json_strings(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            yield from _walk_json_strings(item, f"{path}[{idx}]")
    elif isinstance(obj, str):
        yield (path, obj)


def scan_otlp_payload_pii(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Scan an OTLP JSON span/log payload dictionary for unredacted PII and secrets."""
    hits: List[Dict[str, Any]] = []
    for json_path, text in _walk_json_strings(payload):
        for pii_type, severity, pattern in _PII_PATTERNS:
            for match in pattern.finditer(text):
                hits.append(
                    {
                        "type": pii_type,
                        "severity": severity,
                        "path": json_path,
                        "masked_match": _mask_snippet(match.group(0)),
                    }
                )
        for pan_match in _PAN_CANDIDATE_RE.finditer(text):
            raw_candidate = pan_match.group(0)
            digits_only = "".join(ch for ch in raw_candidate if ch.isdigit())
            if _luhn_valid(digits_only):
                hits.append(
                    {
                        "type": "PAYMENT_CARD_PAN",
                        "severity": "CRITICAL",
                        "path": json_path,
                        "masked_match": _mask_snippet(digits_only),
                    }
                )
    return hits


def assess_cardinality_risk(
    metric_name: str,
    label_cardinalities: Dict[str, int],
    max_safe_series: int = 10_000,
) -> Dict[str, Any]:
    """Deterministically estimate active metric series count and flag toxic label keys."""
    estimated_series = 1
    toxic_labels: List[str] = []
    for label_key, distinct_values in label_cardinalities.items():
        val = max(1, int(distinct_values))
        estimated_series *= val
        norm = label_key.strip().lower()
        if norm in HIGH_CARDINALITY_KEYS or val > 500:
            toxic_labels.append(label_key)

    if estimated_series > max_safe_series * 10 or (toxic_labels and estimated_series > max_safe_series):
        risk_level = "CRITICAL"
    elif estimated_series > max_safe_series or toxic_labels:
        risk_level = "HIGH"
    elif estimated_series > max_safe_series // 2:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "metric_name": metric_name,
        "estimated_series": estimated_series,
        "max_safe_series": max_safe_series,
        "toxic_labels": sorted(set(toxic_labels)),
        "risk_level": risk_level,
        "exceeds_budget": estimated_series > max_safe_series,
    }


def _find_line(lines: Sequence[str], pattern: str, default: int = 1) -> int:
    rx = re.compile(pattern, re.IGNORECASE)
    for idx, line in enumerate(lines, start=1):
        if rx.search(line):
            return idx
    return default


def _extract_top_sections(text: str) -> Dict[str, Tuple[int, str]]:
    """Extract top-level YAML sections (0-indent key:) with starting line numbers."""
    lines = text.splitlines()
    sections: Dict[str, Tuple[int, List[str]]] = {}
    current_key: Optional[str] = None
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            if current_key is not None:
                sections[current_key][1].append(line)
            continue
        if not line.startswith((" ", "\t")) and ":" in line and not stripped.startswith("-"):
            key = line.split(":", 1)[0].strip()
            current_key = key
            sections[current_key] = (idx, [line])
        elif current_key is not None:
            sections[current_key][1].append(line)
    return {k: (ln, "\n".join(buf)) for k, (ln, buf) in sections.items()}


def _make_finding(rule_id: str, file_path: str, line: int, evidence: str) -> Finding:
    meta = OTEL_RULES[rule_id]
    return Finding(
        rule_id=meta.rule_id,
        severity=meta.severity,
        title=meta.title,
        file_path=file_path,
        line=line,
        evidence=evidence.strip(),
        remediation=meta.remediation,
        pillar="OTEL",
        cwe=meta.cwe,
        compliance=meta.compliance,
        ls_mapping=meta.ls_mapping,
    )


def _extract_pipeline_blocks(service_block: str) -> Dict[str, Dict[str, List[str]]]:
    """Parse service.pipelines.<signal>.{receivers,processors,exporters} lists."""
    pipelines: Dict[str, Dict[str, List[str]]] = {}
    lines = service_block.splitlines()
    in_pipelines = False
    current_pipe: Optional[str] = None
    current_field: Optional[str] = None
    pipe_indent = -1
    field_indent = -1

    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if stripped.startswith("pipelines:"):
            in_pipelines = True
            pipe_indent = indent
            continue
        if not in_pipelines:
            continue
        if indent <= pipe_indent and stripped.endswith(":"):
            in_pipelines = False
            continue
        if indent == pipe_indent + 2 and ":" in stripped and not stripped.startswith("-"):
            current_pipe = stripped.split(":", 1)[0].strip()
            pipelines[current_pipe] = {"receivers": [], "processors": [], "exporters": []}
            current_field = None
            continue
        if current_pipe and indent > pipe_indent + 2:
            if stripped.startswith(("receivers:", "processors:", "exporters:")):
                field_name, rest = stripped.split(":", 1)
                current_field = field_name.strip()
                field_indent = indent
                rest = rest.strip()
                if rest.startswith("[") and rest.endswith("]"):
                    items = [x.strip().strip("\"'") for x in rest[1:-1].split(",") if x.strip()]
                    pipelines[current_pipe][current_field].extend(items)
                    current_field = None
            elif current_field and stripped.startswith("-") and indent >= field_indent:
                val = stripped.lstrip("-").strip().strip("\"'")
                if val:
                    pipelines[current_pipe][current_field].append(val)
    return pipelines


def is_otel_related_content(text: str, filename: str = "") -> bool:
    """Determine if a file represents an OTel Collector config, K8s OTel manifest, or OTLP payload."""
    lower_name = filename.lower()
    if any(tok in lower_name for tok in ("otel", "collector", "otlp", "telemetry")):
        return True
    markers = (
        "receivers:",
        "exporters:",
        "opentelemetrycollector",
        "otel-collector",
        "otel/opentelemetry-collector",
        "resourceSpans",
        "resourceLogs",
    )
    return any(m in text for m in markers)


def audit_otel_config_text(text: str, file_path: str = "<memory>") -> List[Finding]:
    """Run deterministic rules OTEL-001..OTEL-015 against an OTel config or K8s manifest string."""
    findings: List[Finding] = []
    lines = text.splitlines()
    sections = _extract_top_sections(text)

    receivers_ln, receivers_blk = sections.get("receivers", (1, ""))
    processors_ln, processors_blk = sections.get("processors", (1, ""))
    exporters_ln, exporters_blk = sections.get("exporters", (1, ""))
    extensions_ln, extensions_blk = sections.get("extensions", (1, ""))
    service_ln, service_blk = sections.get("service", (1, ""))

    # Check if this is an OTLP JSON payload first (PII leak check via OTEL-004/005)
    stripped_text = text.strip()
    if stripped_text.startswith("{") and ("resourceSpans" in stripped_text or "resourceLogs" in stripped_text):
        try:
            payload = json.loads(stripped_text)
            pii_hits = scan_otlp_payload_pii(payload)
            if pii_hits:
                types = sorted({h["type"] for h in pii_hits})
                findings.append(
                    _make_finding(
                        "OTEL-004",
                        file_path,
                        1,
                        f"Unredacted PII/secrets detected in OTLP payload ({len(pii_hits)} hits: {', '.join(types)})",
                    )
                )
        except json.JSONDecodeError:
            pass
        return findings

    # OTEL-001: OTLP receiver on 0.0.0.0 without TLS or with tls.insecure: true
    if receivers_blk and re.search(r"\botlp\s*:", receivers_blk):
        has_wildcard_bind = bool(re.search(r"endpoint\s*:\s*['\"]?(?:0\.0\.0\.0|\[::\]):", receivers_blk))
        has_tls_insecure = bool(re.search(r"insecure\s*:\s*true", receivers_blk, re.IGNORECASE))
        has_cert = bool(re.search(r"cert_file\s*:", receivers_blk))
        if has_tls_insecure or (has_wildcard_bind and not has_cert):
            ln = _find_line(lines, r"(?:0\.0\.0\.0|\[::\]|insecure\s*:\s*true|otlp\s*:)", receivers_ln)
            findings.append(
                _make_finding(
                    "OTEL-001",
                    file_path,
                    ln,
                    "OTLP receiver binds publicly (0.0.0.0/[::]) without TLS cert_file or sets tls.insecure: true.",
                )
            )

    # OTEL-002: OTLP receiver missing authenticator
    if receivers_blk and re.search(r"\botlp\s*:", receivers_blk):
        has_auth = bool(re.search(r"\bauthenticator\s*:", receivers_blk))
        has_client_ca = bool(re.search(r"\bclient_ca_file\s*:", receivers_blk))
        if not has_auth and not has_client_ca:
            ln = _find_line(lines, r"\botlp\s*:", receivers_ln)
            findings.append(
                _make_finding(
                    "OTEL-002",
                    file_path,
                    ln,
                    "OTLP receiver lacks both auth.authenticator and mTLS client_ca_file verification.",
                )
            )

    # OTEL-003: OTLP exporter plaintext / tls.insecure: true / http://
    if exporters_blk:
        insecure_exp = re.search(r"insecure\s*:\s*true", exporters_blk, re.IGNORECASE)
        http_exp = re.search(
            r"endpoint\s*:\s*['\"]?http://(?!127\.0\.0\.1|localhost)",
            exporters_blk,
            re.IGNORECASE,
        )
        if insecure_exp or http_exp:
            ln = _find_line(lines, r"(?:insecure\s*:\s*true|http://)", exporters_ln)
            findings.append(
                _make_finding(
                    "OTEL-003",
                    file_path,
                    ln,
                    "OTLP exporter uses tls.insecure: true or plaintext http:// external endpoint.",
                )
            )

    # Parse pipelines for OTEL-004, OTEL-006, OTEL-007, OTEL-008
    pipelines = _extract_pipeline_blocks(service_blk) if service_blk else {}

    # OTEL-004: Missing redaction / transform scrubbing processor in traces or logs pipeline
    for pname, pconf in pipelines.items():
        if pname.startswith(("traces", "logs")):
            procs = pconf.get("processors", [])
            has_pii_scrub = any(
                p.startswith(("redaction", "transform", "attributes/pii", "attributes/redact"))
                for p in procs
            )
            if not has_pii_scrub:
                ln = _find_line(lines, rf"^\s+{re.escape(pname)}\s*:", service_ln)
                findings.append(
                    _make_finding(
                        "OTEL-004",
                        file_path,
                        ln,
                        f"Pipeline '{pname}' omits redaction or OTTL transform PII scrubbing processor (processors={procs}).",
                    )
                )
                break

    # OTEL-005: Weak redaction processor config (allow_all_keys: true or missing blocked_values)
    if processors_blk and re.search(r"\bredaction(?:/[\w-]+)?\s*:", processors_blk):
        allow_all = bool(re.search(r"allow_all_keys\s*:\s*true", processors_blk, re.IGNORECASE))
        has_blocked = bool(re.search(r"blocked_values\s*:", processors_blk))
        if allow_all or not has_blocked:
            ln = _find_line(lines, r"(?:allow_all_keys\s*:\s*true|redaction)", processors_ln)
            findings.append(
                _make_finding(
                    "OTEL-005",
                    file_path,
                    ln,
                    "Redaction processor sets allow_all_keys: true or omits blocked_values PII regex list.",
                )
            )

    # OTEL-006: Verbose debug/logging exporter in production
    if exporters_blk and re.search(r"\b(?:debug|logging)\s*:", exporters_blk):
        if re.search(r"(?:verbosity|loglevel)\s*:\s*['\"]?(?:detailed|debug)['\"]?", exporters_blk, re.IGNORECASE):
            ln = _find_line(lines, r"(?:verbosity|loglevel)\s*:\s*['\"]?(?:detailed|debug)", exporters_ln)
            findings.append(
                _make_finding(
                    "OTEL-006",
                    file_path,
                    ln,
                    "Debug/logging exporter configured with detailed/debug verbosity, exposing full span/log payloads.",
                )
            )

    # OTEL-007: Missing memory_limiter as first processor in pipelines
    if pipelines:
        for pname, pconf in pipelines.items():
            procs = pconf.get("processors", [])
            if not procs or not procs[0].startswith("memory_limiter"):
                ln = _find_line(lines, rf"^\s+{re.escape(pname)}\s*:", service_ln)
                findings.append(
                    _make_finding(
                        "OTEL-007",
                        file_path,
                        ln,
                        f"Pipeline '{pname}' does not place memory_limiter as its first processor (first={procs[0] if procs else 'none'}).",
                    )
                )
                break

    # OTEL-008: Missing batch processor or oversized queue/batch
    missing_batch = False
    for pname, pconf in pipelines.items():
        procs = pconf.get("processors", [])
        if not any(p.startswith("batch") for p in procs):
            missing_batch = True
            break
    oversized_queue = False
    for qm in re.finditer(r"queue_size\s*:\s*(\d+)", exporters_blk):
        if int(qm.group(1)) > 5000:
            oversized_queue = True
    for bm in re.finditer(r"send_batch_max_size\s*:\s*(\d+)", processors_blk):
        if int(bm.group(1)) > 8192:
            oversized_queue = True
    if missing_batch or oversized_queue:
        ln = _find_line(lines, r"(?:queue_size|send_batch_max_size|pipelines\s*:)", service_ln)
        findings.append(
            _make_finding(
                "OTEL-008",
                file_path,
                ln,
                "Pipeline omits batch processor or exceeds safe queue_size (>5000) / send_batch_max_size (>8192) limits.",
            )
        )

    # OTEL-009: High-cardinality attribute promotion in spanmetrics / metrics / resource processors
    if processors_blk or re.search(r"\bspanmetrics\s*:", text):
        search_scope = processors_blk + "\n" + sections.get("connectors", (1, ""))[1]
        toxic_found: List[str] = []
        for m in re.finditer(r"(?:name|key)\s*:\s*['\"]?([a-zA-Z0-9_.-]+)['\"]?", search_scope):
            attr = m.group(1).lower()
            if attr in HIGH_CARDINALITY_KEYS:
                # Ignore if explicitly deleted/hashed via action: delete or action: hash
                ctx_start = max(0, m.start() - 120)
                ctx_end = min(len(search_scope), m.end() + 120)
                ctx = search_scope[ctx_start:ctx_end].lower()
                if not re.search(r"action\s*:\s*(?:delete|hash)", ctx):
                    toxic_found.append(attr)
        if toxic_found:
            ln = _find_line(lines, rf"\b{re.escape(toxic_found[0])}\b", processors_ln)
            findings.append(
                _make_finding(
                    "OTEL-009",
                    file_path,
                    ln,
                    f"High-cardinality attribute(s) promoted without deletion/hashing: {', '.join(sorted(set(toxic_found)))}.",
                )
            )

    # OTEL-010: Hardcoded secrets / API keys / Bearer tokens in config
    secret_patterns = (
        r"(?i)(?:authorization|x-api-key|api[_-]?key|dd-api-key|x-honeycomb-team)\s*:\s*['\"]?(?!\$\{)(?:Bearer\s+)?[A-Za-z0-9._+/=-]{12,}['\"]?",
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        r"\bsk-(?:live|test|proj)?[A-Za-z0-9_-]{16,}\b",
    )
    for sp in secret_patterns:
        m = re.search(sp, text)
        if m:
            ln = _find_line(lines, sp, exporters_ln)
            findings.append(
                _make_finding(
                    "OTEL-010",
                    file_path,
                    ln,
                    "Hardcoded credential or bearer token found in Collector configuration instead of ${env:...} reference.",
                )
            )
            break

    # OTEL-011: Wildcard CORS on OTLP HTTP receiver
    if receivers_blk and re.search(r"allowed_origins\s*:\s*(?:\[\s*['\"]?\*['\"]?\s*\]|\n\s*-\s*['\"]?\*['\"]?)", receivers_blk):
        ln = _find_line(lines, r"allowed_origins", receivers_ln)
        findings.append(
            _make_finding(
                "OTEL-011",
                file_path,
                ln,
                "OTLP HTTP receiver allows wildcard CORS origin ('*'), permitting cross-origin telemetry injection.",
            )
        )

    # OTEL-012: Diagnostic extensions exposed on 0.0.0.0
    if extensions_blk:
        for ext_name in ("pprof", "zpages", "health_check"):
            ext_match = re.search(rf"\b{ext_name}\s*:(.*?)(?=\n  [a-zA-Z0-9_-]+\s*:|\Z)", extensions_blk, re.DOTALL)
            if ext_match and re.search(r"endpoint\s*:\s*['\"]?(?:0\.0\.0\.0|\[::\]):", ext_match.group(1)):
                ln = _find_line(lines, rf"\b{ext_name}\s*:", extensions_ln)
                findings.append(
                    _make_finding(
                        "OTEL-012",
                        file_path,
                        ln,
                        f"Diagnostic extension '{ext_name}' binds publicly on 0.0.0.0/[::].",
                    )
                )
                break

    # OTEL-013: Kubernetes OTel Collector workload securityContext / hostPath
    if re.search(r"kind\s*:\s*(?:DaemonSet|Deployment|OpenTelemetryCollector)", text):
        bad_priv = bool(re.search(r"privileged\s*:\s*true", text, re.IGNORECASE))
        bad_root = bool(re.search(r"runAsNonRoot\s*:\s*false|runAsUser\s*:\s*0\b", text, re.IGNORECASE))
        bad_escal = bool(re.search(r"allowPrivilegeEscalation\s*:\s*true", text, re.IGNORECASE))
        writable_host = bool(
            re.search(r"hostPath\s*:", text)
            and re.search(r"mountPath\s*:\s*['\"]?(?:/var/log|/host|/etc|/var/lib/docker)['\"]?", text)
            and not re.search(r"readOnly\s*:\s*true", text, re.IGNORECASE)
        )
        if bad_priv or bad_root or bad_escal or writable_host:
            ln = _find_line(
                lines,
                r"(?:privileged\s*:\s*true|runAsNonRoot\s*:\s*false|runAsUser\s*:\s*0|allowPrivilegeEscalation\s*:\s*true|hostPath\s*:)",
                1,
            )
            findings.append(
                _make_finding(
                    "OTEL-013",
                    file_path,
                    ln,
                    "OTel Collector Kubernetes manifest runs privileged/as root or mounts hostPath without readOnly: true.",
                )
            )

    # OTEL-014: filelog receiver missing exclusion filters
    if receivers_blk and re.search(r"\bfilelog(?:/[\w-]+)?\s*:", receivers_blk):
        has_exclude = bool(re.search(r"\bexclude\s*:", receivers_blk))
        if not has_exclude:
            ln = _find_line(lines, r"\bfilelog", receivers_ln)
            findings.append(
                _make_finding(
                    "OTEL-014",
                    file_path,
                    ln,
                    "filelog receiver defines log collection without explicit exclude filters for sensitive namespaces/paths.",
                )
            )

    # OTEL-015: Unencrypted file_storage or tail_sampling lacking error/security keep policy
    has_unsafe_storage = bool(
        extensions_blk
        and re.search(r"\bfile_storage(?:/[\w-]+)?\s*:", extensions_blk)
        and re.search(r"directory\s*:\s*['\"]?/tmp(?:/|['\"\s])", extensions_blk)
    )
    has_unsafe_tail = bool(
        processors_blk
        and re.search(r"\btail_sampling\s*:", processors_blk)
        and not re.search(r"type\s*:\s*['\"]?(?:status_code|string_attribute|and)['\"]?", processors_blk)
    )
    if has_unsafe_storage or has_unsafe_tail:
        ln = _find_line(lines, r"(?:file_storage|tail_sampling)", extensions_ln if has_unsafe_storage else processors_ln)
        findings.append(
            _make_finding(
                "OTEL-015",
                file_path,
                ln,
                "Collector stores persistent queue in unencrypted /tmp file_storage or tail_sampling lacks status_code/security preservation policy.",
            )
        )

    return findings


def scan_path(target: Path) -> List[Finding]:
    """Scan a single file or recursively scan a directory for OpenTelemetry security findings."""
    findings: List[Finding] = []
    if target.is_file():
        text = target.read_text(encoding="utf-8", errors="replace")
        if is_otel_related_content(text, target.name):
            findings.extend(audit_otel_config_text(text, str(target)))
        return findings

    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "__pycache__", "node_modules", ".venv"})
        for fname in sorted(files):
            if not fname.endswith((".yaml", ".yml", ".json")):
                continue
            fpath = Path(root) / fname
            text = fpath.read_text(encoding="utf-8", errors="replace")
            if is_otel_related_content(text, fname):
                findings.extend(audit_otel_config_text(text, str(fpath)))
    return findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="OpenTelemetry Collector & Observability PII Vault Auditor (OTEL-001..OTEL-015)"
    )
    parser.add_argument("target", help="Path to OTel YAML/JSON config file or directory")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="HIGH",
        help="Minimum severity that triggers fail-closed exit code 2 (default: HIGH)",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"ERROR: target path does not exist: {target}", file=sys.stderr)
        return 2

    findings = scan_path(target)
    threshold = SEVERITY_ORDER[args.fail_on]
    blocking = [f for f in findings if SEVERITY_ORDER[f.severity] >= threshold]

    if args.json:
        payload = {
            "pillar": "OTEL",
            "target": str(target),
            "fail_on": args.fail_on,
            "total_findings": len(findings),
            "blocking_findings": len(blocking),
            "status": "BLOCKED" if blocking else "PASSED",
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"[OTEL-AUDITOR] Scanned: {target} | Findings: {len(findings)} | Blocking (>={args.fail_on}): {len(blocking)}")
        for f in findings:
            print(f"  [{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.title}")

    return 2 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
