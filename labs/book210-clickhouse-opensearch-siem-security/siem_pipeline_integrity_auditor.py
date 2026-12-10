#!/usr/bin/env python3
"""
High-Volume SIEM Pipeline Integrity & Detection-as-Code Auditor (Pillar III)
=============================================================================
Zero-dependency Python 3.11+ static & cryptographic integrity auditor for Book210_EN:
  Book210_EN_ClickHouse_OpenSearch_And_HighVolume_SIEM_Security_9_99USD

Product Alignment: LS-121 | LS-123 | LS-115 ($799) | tool_261 & tool_263

Implements 15 deterministic SIEM pipeline integrity rules (SIEM-001 through SIEM-015)
plus built-in cryptographic SHA-256 Hash-Chain & Merkle Tree log tamper verification:
  - Sigma Detection-as-Code YAML rules (.yml, .yaml)
  - SIEM ingestion, SOAR webhook, retention, quota, and Merkle-manifest JSON (.json)

Zero third-party dependencies. Always run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B siem_pipeline_integrity_auditor.py --target <path>
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

TOOL_NAME = "SIEMPipelineIntegrityAuditor"
TOOL_VERSION = "1.0.0"
PRODUCT_PACK = "LS-115 ($799) | LS-121 / LS-123"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: str
    pillar: str
    pack: str
    cwe: str
    compliance: tuple[str, ...]
    remediation: str


RULES: dict[str, RuleMeta] = {
    "SIEM-001": RuleMeta(
        rule_id="SIEM-001",
        title="Sigma Detection-as-Code Rule Quality Defect or Dangerous Suppression Filter",
        severity="HIGH",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-778",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.16", "NIST SP 800-92", "EU NIS2 Art 21"),
        remediation=(
            "Require UUID id, active status, severity level, logsource, MITRE ATT&CK tags, and condition on "
            "all Sigma rules; forbid wildcard admin/svc_* suppression filters that blind high-severity alerts."
        ),
    ),
    "SIEM-002": RuleMeta(
        rule_id="SIEM-002",
        title="Ingestion Timestamp Spoofing Risk or Unbounded Clock-Skew Window",
        severity="CRITICAL",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-290",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.17", "PCI-DSS 4.0 Req 10.6", "NIST SP 800-92"),
        remediation=(
            "Stamp an immutable server-side ingest_timestamp at the collector edge, enforce NTP/chrony sync, "
            "and cap max_clock_skew_seconds <= 300 with automated alerting on backdated/future-dated events."
        ),
    ),
    "SIEM-003": RuleMeta(
        rule_id="SIEM-003",
        title="Multi-Tenant SIEM Table/Index Namespace Isolation Breach",
        severity="CRITICAL",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-284",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.3", "PCI-DSS 4.0 Req 7.2", "HIPAA 164.312(a)(1)"),
        remediation=(
            "Enforce mandatory tenant_id partition keys or per-tenant index prefixes, assert tenant context on "
            "every query, and forbid cross-tenant joins across shared SIEM namespaces."
        ),
    ),
    "SIEM-004": RuleMeta(
        rule_id="SIEM-004",
        title="Missing Ingestion Drop, Queue Saturation, or Backpressure Alert Gates",
        severity="HIGH",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-778",
        compliance=("SOC 2 A1.2", "ISO 27001:2022 A.8.15", "NIST SP 800-92", "EU NIS2 Art 21"),
        remediation=(
            "Configure paging alerts for dropped_events_total > 0, disk buffer utilization >= 80%, "
            "and end-to-end ingestion_lag_seconds SLA violations."
        ),
    ),
    "SIEM-005": RuleMeta(
        rule_id="SIEM-005",
        title="Missing or Broken Cryptographic Merkle Tree / Hash-Chain Log Tamper Evidence",
        severity="CRITICAL",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-354",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 10.3", "HIPAA 164.312(c)(1)", "NIST SP 800-92"),
        remediation=(
            "Chain forensic audit batches using SHA-256/SHA-384/SHA-512 prev_hash links, compute periodic "
            "Merkle roots anchored via KMS asymmetric signatures or RFC 3161 TSA, and verify integrity continuously."
        ),
    ),
    "SIEM-006": RuleMeta(
        rule_id="SIEM-006",
        title="SOAR Webhook Missing HMAC-SHA256 Verification or Exposed to SSRF",
        severity="CRITICAL",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-918",
        compliance=("SOC 2 CC6.6", "ISO 27001:2022 A.8.20", "PCI-DSS 4.0 Req 1.3", "EU NIS2 Art 21"),
        remediation=(
            "Enforce HTTPS-only SOAR webhooks with HMAC-SHA256 + timestamp replay checks, explicit destination "
            "egress allowlists, and hard blocks on RFC1918, loopback, and cloud metadata (169.254.169.254) IPs."
        ),
    ),
    "SIEM-007": RuleMeta(
        rule_id="SIEM-007",
        title="Missing High-Cardinality Label and Field Explosion Guardrails",
        severity="HIGH",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-400",
        compliance=("SOC 2 A1.2", "ISO 27001:2022 A.8.6"),
        remediation=(
            "Enforce explicit max_unique_labels/cardinality ceilings, exclude ephemeral IDs (request_id, trace_id, "
            "session_id, raw_url) from LowCardinality/indexed keyword fields, and route raw payloads to bloom/JSON blobs."
        ),
    ),
    "SIEM-008": RuleMeta(
        rule_id="SIEM-008",
        title="Missing Regulatory Retention WORM Lock or Dual-Control Legal-Hold Enforcement",
        severity="HIGH",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-779",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 10.5", "HIPAA 164.316(b)(2)"),
        remediation=(
            "Enable immutable WORM retention >= 365 days for compliance logs, support instant legal_hold_enabled "
            "locks overriding TTL deletion, and enforce dual-control approval for retention reductions."
        ),
    ),
    "SIEM-009": RuleMeta(
        rule_id="SIEM-009",
        title="Missing Hot-Tier Ingestion Quota and EDoS Cost Circuit Breaker",
        severity="HIGH",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-770",
        compliance=("SOC 2 A1.2", "ISO 27001:2022 A.8.6"),
        remediation=(
            "Set per-tenant daily_ingest_gb_quota limits, rate-limit noisy producers, and trigger automated "
            "cold-tier spillover and FinOps cost anomaly alerts when ingestion exceeds baseline thresholds."
        ),
    ),
    "SIEM-010": RuleMeta(
        rule_id="SIEM-010",
        title="Detection-as-Code MITRE ATT&CK Coverage Gap or Missing Rule Unit Tests",
        severity="HIGH",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-778",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.16", "NIST SP 800-92", "EU NIS2 Art 21"),
        remediation=(
            "Maintain verified Sigma/SQL detections covering credential_access, defense_evasion, "
            "privilege_escalation, and exfiltration tactics, each paired with automated positive/negative test cases."
        ),
    ),
    "SIEM-011": RuleMeta(
        rule_id="SIEM-011",
        title="Unauthenticated or Plaintext Syslog, OTLP, or Kafka Ingestion Transport",
        severity="HIGH",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-319",
        compliance=("SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2", "HIPAA 164.312(e)"),
        remediation=(
            "Migrate UDP/514 and plaintext TCP syslog to RFC 5425 TLS/mTLS (port 6514), enforce TLS on OTLP "
            "receivers, and mandate SASL_SSL / mTLS authentication on all Kafka telemetry topics."
        ),
    ),
    "SIEM-012": RuleMeta(
        rule_id="SIEM-012",
        title="Unverified Threat-Intelligence or Enrichment Lookup Feed Integrity",
        severity="MEDIUM",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-494",
        compliance=("SOC 2 CC7.1", "ISO 27001:2022 A.5.7"),
        remediation=(
            "Fetch threat-intel IOC and GeoIP enrichment feeds exclusively over HTTPS with SHA-256 checksum / "
            "signature verification and freshness TTL alerts."
        ),
    ),
    "SIEM-013": RuleMeta(
        rule_id="SIEM-013",
        title="SOAR Auto-Remediation Missing Blast-Radius Cap or Tier-0 Approval Gate",
        severity="HIGH",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-863",
        compliance=("SOC 2 CC7.3", "ISO 27001:2022 A.5.26", "EU NIS2 Art 21"),
        remediation=(
            "Enforce max_targets_per_hour caps, dry-run canary validation, and mandatory human-in-the-loop "
            "approval before automated host isolation, session revocation, or CIDR blocking impacts Tier-0 assets."
        ),
    ),
    "SIEM-014": RuleMeta(
        rule_id="SIEM-014",
        title="Unnormalized Event Schema Drift (Missing OCSF / ECS Contract Enforcement)",
        severity="MEDIUM",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-20",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "NIST SP 800-92"),
        remediation=(
            "Validate inbound security telemetry against versioned OCSF or ECS schemas in CI and edge VRL "
            "transforms so upstream field renames never silently break downstream detections."
        ),
    ),
    "SIEM-015": RuleMeta(
        rule_id="SIEM-015",
        title="Absent Detection Engine Heartbeat and End-to-End Dead-Man's-Switch Canary",
        severity="HIGH",
        pillar="SIEM Pipeline Integrity",
        pack=PRODUCT_PACK,
        cwe="CWE-778",
        compliance=("SOC 2 A1.2", "ISO 27001:2022 A.8.16", "NIST SP 800-92"),
        remediation=(
            "Deploy a continuous synthetic canary event emitter and external dead-man's-switch alert verifying "
            "ingestion-to-alert pipeline health every <= 15 minutes."
        ),
    ),
}

HIGH_CARDINALITY_FIELDS = {
    "request_id", "trace_id", "span_id", "session_id", "raw_url", "query_string",
    "user_agent", "correlation_id", "uuid", "jwt", "cookie",
}

DESTRUCTIVE_SOAR_ACTIONS = {
    "isolate_host", "revoke_all_sessions", "block_cidr", "disable_user",
    "terminate_instance", "delete_iam_key", "quarantine_account",
}

REQUIRED_MITRE_TACTICS = {
    "attack.credential_access",
    "attack.defense_evasion",
    "attack.privilege_escalation",
    "attack.exfiltration",
}

BROAD_SUPPRESSION_TOKENS = {"*", "admin*", "svc_*", "root", "system", ".*", "all"}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    file_path: str
    resource: str
    evidence: str
    remediation: str
    pillar: str = "SIEM Pipeline Integrity"
    pack: str = PRODUCT_PACK
    cwe: str = ""
    compliance: list[str] = field(default_factory=list)
    line: int = 1


def _make_finding(rule_id: str, file_path: str, resource: str, evidence: str, line: int = 1) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=meta.rule_id,
        title=meta.title,
        severity=meta.severity,
        file_path=str(file_path),
        resource=resource,
        evidence=evidence,
        remediation=meta.remediation,
        pillar=meta.pillar,
        pack=meta.pack,
        cwe=meta.cwe,
        compliance=list(meta.compliance),
        line=line,
    )


def _line_of(text: str, needle: str) -> int:
    idx = text.lower().find(needle.lower())
    return text[:idx].count("\n") + 1 if idx >= 0 else 1


# ---------------------------------------------------------------------------
# Cryptographic Merkle Tree & SHA-256 Hash-Chain Verification Primitives
# ---------------------------------------------------------------------------

def canonical_event_hash(event: dict[str, Any], prev_hash: str) -> str:
    """Compute deterministic SHA-256 hash linking prev_hash + canonical JSON payload."""
    body = {k: v for k, v in event.items() if k not in ("entry_hash", "prev_hash")}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(prev_hash.encode("utf-8") + b"|" + canonical).hexdigest()


def compute_merkle_root(hex_hashes: list[str]) -> str:
    """Compute binary SHA-256 Merkle root over a list of leaf hex digests."""
    if not hex_hashes:
        return hashlib.sha256(b"").hexdigest()
    level = list(hex_hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            combined = (level[idx] + level[idx + 1]).encode("utf-8")
            next_level.append(hashlib.sha256(combined).hexdigest())
        level = next_level
    return level[0]


def verify_hash_chain(entries: list[dict[str, Any]], expected_merkle_root: str | None = None, genesis_hash: str = "0" * 64) -> tuple[bool, str]:
    """Verify sequential SHA-256 prev_hash linkage and optional Merkle root over forensic log entries."""
    if not entries:
        return False, "Audit hash-chain batch is empty."
    prev = genesis_hash
    leaf_hashes: list[str] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            return False, f"Entry index {idx} is not a JSON object."
        recorded_prev = str(entry.get("prev_hash", ""))
        recorded_hash = str(entry.get("entry_hash", ""))
        if recorded_prev != prev:
            return False, f"Hash-chain discontinuity at index {idx}: expected prev_hash={prev[:12]}..., got {recorded_prev[:12]}...."
        expected = canonical_event_hash(entry, prev)
        if recorded_hash != expected:
            return False, f"Tampered log payload at index {idx}: entry_hash mismatch."
        leaf_hashes.append(recorded_hash)
        prev = recorded_hash
    if expected_merkle_root is not None:
        actual_root = compute_merkle_root(leaf_hashes)
        if actual_root != expected_merkle_root:
            return False, f"Merkle root mismatch: expected {expected_merkle_root[:16]}..., computed {actual_root[:16]}...."
    return True, f"Verified {len(entries)} chained entries (merkle_root={compute_merkle_root(leaf_hashes)[:16]}...)."


def _is_ssrf_risk_url(url: str) -> tuple[bool, str]:
    """Check whether a webhook URL uses plaintext HTTP or targets private/link-local/metadata endpoints."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme != "https":
        return True, f"non-HTTPS scheme '{scheme or 'empty'}'"
    if not host:
        return True, "missing hostname"
    if host in ("localhost", "metadata.google.internal", "metadata", "169.254.169.254", "::1"):
        return True, f"prohibited loopback/metadata host '{host}'"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return True, f"private/link-local/reserved IP '{host}'"
    except ValueError:
        if host.endswith(".internal") or host.endswith(".local"):
            return True, f"internal DNS suffix '{host}'"
    return False, ""


def _parse_sigma_yaml_stdlib(text: str) -> dict[str, Any]:
    """Minimal stdlib YAML parser tuned for Sigma rules and SIEM YAML specs."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, Any, dict[str, Any] | None, str | None]] = [(-1, root, None, None)]

    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue
        indent = len(raw) - len(raw.lstrip(" "))

        if stripped.startswith("- "):
            while len(stack) > 1 and indent < stack[-1][0]:
                stack.pop()
            top_i, top_c, p_dict, p_key = stack[-1]
            if isinstance(top_c, dict) and not top_c and p_dict is not None and p_key is not None:
                lst: list[Any] = []
                p_dict[p_key] = lst
                stack[-1] = (top_i, lst, p_dict, p_key)
                top_c = lst
            if isinstance(top_c, list):
                val_s = stripped[2:].strip().strip("'").strip('"')
                top_c.append(val_s)
            continue

        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        container = stack[-1][1]
        if not isinstance(container, dict):
            while len(stack) > 1 and not isinstance(stack[-1][1], dict):
                stack.pop()
            container = stack[-1][1]
        if not isinstance(container, dict) or ":" not in stripped:
            continue

        k, v = stripped.split(":", 1)
        k = k.strip().strip("'").strip('"')
        v = v.strip()
        if v == "":
            child: dict[str, Any] = {}
            container[k] = child
            stack.append((indent, child, container, k))
        elif v.startswith("[") and v.endswith("]"):
            inner = v[1:-1].strip()
            container[k] = [x.strip().strip("'").strip('"') for x in inner.split(",") if x.strip()]
        else:
            if v.lower() == "true":
                container[k] = True
            elif v.lower() == "false":
                container[k] = False
            elif re.fullmatch(r"-?\d+", v):
                container[k] = int(v)
            else:
                container[k] = v.strip("'").strip('"')
    return root


def audit_sigma_yaml(text: str, file_path: str) -> list[Finding]:
    """Audit Sigma Detection-as-Code YAML rules (SIEM-001, SIEM-010)."""
    findings: list[Finding] = []
    parsed = _parse_sigma_yaml_stdlib(text)
    if "detection" not in parsed and "logsource" not in parsed:
        return findings

    rule_title = str(parsed.get("title", Path(file_path).name))

    # Required metadata fields
    missing = [k for k in ("id", "status", "level", "logsource", "detection") if not parsed.get(k)]
    if missing:
        findings.append(_make_finding(
            "SIEM-001", file_path, f"sigma.{rule_title}",
            f"Sigma rule '{rule_title}' missing mandatory fields: {', '.join(missing)}.",
            1,
        ))

    status = str(parsed.get("status", "")).lower()
    if status in ("deprecated", "unsupported"):
        findings.append(_make_finding(
            "SIEM-001", file_path, f"sigma.{rule_title}.status",
            f"Sigma rule '{rule_title}' has inactive production status='{status}'.",
            _line_of(text, "status:"),
        ))

    tags = parsed.get("tags") or []
    if not isinstance(tags, list) or not any(str(t).lower().startswith("attack.") for t in tags):
        findings.append(_make_finding(
            "SIEM-001", file_path, f"sigma.{rule_title}.tags",
            f"Sigma rule '{rule_title}' omits MITRE ATT&CK taxonomy tags (attack.*).",
            _line_of(text, "tags:") if "tags:" in text else 1,
        ))

    detection = parsed.get("detection")
    if isinstance(detection, dict):
        cond = str(detection.get("condition", "")).strip()
        if not cond:
            findings.append(_make_finding(
                "SIEM-001", file_path, f"sigma.{rule_title}.detection",
                f"Sigma rule '{rule_title}' omits detection.condition expression.",
                _line_of(text, "detection:"),
            ))

        # Anti-suppression check: broad filter_* blocks excluding admin/svc_*/wildcards
        for dkey, dval in detection.items():
            if str(dkey).lower().startswith("filter"):
                serialized = json.dumps(dval).lower()
                for tok in BROAD_SUPPRESSION_TOKENS:
                    if f'"{tok}"' in serialized or f"'{tok}'" in serialized:
                        findings.append(_make_finding(
                            "SIEM-001", file_path, f"sigma.{rule_title}.detection.{dkey}",
                            f"Sigma filter '{dkey}' suppresses overly broad principal/pattern '{tok}', creating an evasion blind spot.",
                            _line_of(text, str(dkey)),
                        ))
                        break

    # SIEM-010: unit test fixtures presence when rule declares test_cases=false or empty
    if "test_cases" in parsed and not parsed["test_cases"]:
        findings.append(_make_finding(
            "SIEM-010", file_path, f"sigma.{rule_title}.test_cases",
            f"Sigma rule '{rule_title}' defines empty test_cases fixtures.",
            _line_of(text, "test_cases"),
        ))

    return findings


def audit_siem_pipeline_json(data: dict[str, Any], file_path: str) -> list[Finding]:
    """Audit SIEM pipeline integrity, timestamp spoofing, Merkle chains, SOAR, cardinality, quotas, and canaries."""
    findings: list[Finding] = []
    if not isinstance(data, dict):
        return findings

    siem = data.get("siem_pipeline") if isinstance(data.get("siem_pipeline"), dict) else data
    if not isinstance(siem, dict):
        return findings

    # Guard against unrelated JSON files
    siem_keys = {
        "timestamp_governance", "multi_tenancy", "backpressure_alerts", "tamper_evidence",
        "soar_webhooks", "cardinality_guardrails", "retention_governance", "hot_tier_quotas",
        "detection_coverage", "ingestion_transports", "threat_intel_feeds", "soar_playbooks",
        "schema_governance", "heartbeat_canary", "sigma_rules",
    }
    if not siem_keys.intersection(siem.keys()):
        return findings

    # --- SIEM-001: Embedded Sigma rules summary ---
    for srule in siem.get("sigma_rules", []):
        if not isinstance(srule, dict):
            continue
        rname = str(srule.get("title", srule.get("id", "unnamed_sigma")))
        if not srule.get("id") or not srule.get("condition") or not srule.get("mitre_tags"):
            findings.append(_make_finding(
                "SIEM-001", file_path, f"siem.sigma.{rname}",
                f"Sigma rule '{rname}' missing id, condition, or mitre_tags.",
            ))
        if srule.get("wildcard_suppression") is True or str(srule.get("status", "")).lower() == "deprecated":
            findings.append(_make_finding(
                "SIEM-001", file_path, f"siem.sigma.{rname}",
                f"Sigma rule '{rname}' uses wildcard suppression or deprecated status.",
            ))

    # --- SIEM-002: Timestamp spoofing & clock-skew bounds ---
    ts_gov = siem.get("timestamp_governance")
    if isinstance(ts_gov, dict):
        if ts_gov.get("preserve_server_ingest_timestamp") is not True:
            findings.append(_make_finding(
                "SIEM-002", file_path, "siem.timestamp_governance",
                "Pipeline trusts client @timestamp without stamping immutable server ingest_timestamp.",
            ))
        skew = ts_gov.get("max_clock_skew_seconds")
        if skew is None or (isinstance(skew, (int, float)) and (skew <= 0 or skew > 300)):
            findings.append(_make_finding(
                "SIEM-002", file_path, "siem.timestamp_governance.clock_skew",
                f"Clock-skew tolerance max_clock_skew_seconds={skew} is unset or exceeds 300s anti-backdating limit.",
            ))
        if ts_gov.get("alert_on_backdated_events") is False:
            findings.append(_make_finding(
                "SIEM-002", file_path, "siem.timestamp_governance.alert",
                "Alerting on backdated/future-dated event timestamps is disabled.",
            ))

    # --- SIEM-003: Multi-tenant namespace isolation ---
    mt = siem.get("multi_tenancy")
    if isinstance(mt, dict):
        if mt.get("tenant_partition_enforced") is not True or mt.get("cross_tenant_joins_allowed") is True:
            findings.append(_make_finding(
                "SIEM-003", file_path, "siem.multi_tenancy",
                "Multi-tenant SIEM namespace lacks mandatory tenant partition enforcement or allows cross-tenant joins.",
            ))
        if mt.get("require_tenant_context_header") is False:
            findings.append(_make_finding(
                "SIEM-003", file_path, "siem.multi_tenancy.context",
                "Query gateway does not enforce authenticated tenant_id context assertion.",
            ))

    # --- SIEM-004: Ingestion drop / backpressure alert gates ---
    bp = siem.get("backpressure_alerts")
    if isinstance(bp, dict):
        if bp.get("dropped_events_alert_enabled") is not True:
            findings.append(_make_finding(
                "SIEM-004", file_path, "siem.backpressure_alerts.dropped_events",
                "Alert gate for dropped_events_total > 0 is disabled or absent.",
            ))
        buf_thresh = bp.get("buffer_utilization_alert_pct")
        if buf_thresh is None or (isinstance(buf_thresh, (int, float)) and buf_thresh > 85):
            findings.append(_make_finding(
                "SIEM-004", file_path, "siem.backpressure_alerts.buffer",
                f"Disk buffer saturation alert threshold ({buf_thresh}%) is absent or > 85%.",
            ))
        if bp.get("ingestion_lag_sla_alert_enabled") is False:
            findings.append(_make_finding(
                "SIEM-004", file_path, "siem.backpressure_alerts.lag",
                "Ingestion latency SLA alert gate is disabled.",
            ))

    # --- SIEM-005: Cryptographic Merkle / Hash-Chain Tamper Evidence ---
    te = siem.get("tamper_evidence")
    if isinstance(te, dict):
        if te.get("hash_chain_enabled") is not True:
            findings.append(_make_finding(
                "SIEM-005", file_path, "siem.tamper_evidence",
                "Cryptographic hash-chain tamper evidence is disabled on forensic SIEM logs.",
            ))
        alg = str(te.get("hash_algorithm", "")).lower()
        if te.get("hash_chain_enabled") is True and alg not in ("sha256", "sha384", "sha512", "blake2b"):
            findings.append(_make_finding(
                "SIEM-005", file_path, "siem.tamper_evidence.algorithm",
                f"Weak or missing cryptographic digest algorithm '{alg or 'unset'}' (require sha256/sha384/sha512).",
            ))
        if te.get("merkle_anchoring_enabled") is False:
            findings.append(_make_finding(
                "SIEM-005", file_path, "siem.tamper_evidence.merkle",
                "Periodic Merkle root anchoring (KMS/RFC 3161 TSA) is disabled.",
            ))
        batch = te.get("sample_audit_batch")
        if isinstance(batch, list):
            expected_root = te.get("expected_merkle_root")
            genesis = str(te.get("genesis_hash", "0" * 64))
            ok, msg = verify_hash_chain(batch, expected_merkle_root=expected_root, genesis_hash=genesis)
            if not ok:
                findings.append(_make_finding(
                    "SIEM-005", file_path, "siem.tamper_evidence.verification",
                    f"Cryptographic hash-chain / Merkle verification FAILED: {msg}",
                ))

    # --- SIEM-006: SOAR webhooks HMAC & SSRF allowlist ---
    for wh in siem.get("soar_webhooks", []):
        if not isinstance(wh, dict):
            continue
        wname = str(wh.get("name", "unnamed_webhook"))
        url = str(wh.get("url", ""))
        if wh.get("hmac_verification_enabled") is not True:
            findings.append(_make_finding(
                "SIEM-006", file_path, f"siem.soar_webhook.{wname}",
                f"SOAR webhook '{wname}' lacks HMAC-SHA256 signature verification.",
            ))
        if wh.get("ssrf_egress_allowlist_enforced") is not True:
            findings.append(_make_finding(
                "SIEM-006", file_path, f"siem.soar_webhook.{wname}",
                f"SOAR webhook '{wname}' lacks an enforced destination egress allowlist.",
            ))
        if url:
            risky, reason = _is_ssrf_risk_url(url)
            if risky:
                findings.append(_make_finding(
                    "SIEM-006", file_path, f"siem.soar_webhook.{wname}.url",
                    f"SOAR webhook '{wname}' targets unsafe endpoint '{url}' ({reason}).",
                ))

    # --- SIEM-007: High-cardinality label/field explosion guardrails ---
    card = siem.get("cardinality_guardrails")
    if isinstance(card, dict):
        if card.get("enforced") is not True or (card.get("max_unique_labels") or 0) <= 0:
            findings.append(_make_finding(
                "SIEM-007", file_path, "siem.cardinality_guardrails",
                "High-cardinality label explosion guardrails are disabled or lack max_unique_labels cap.",
            ))
        indexed = {str(f).lower() for f in card.get("indexed_label_fields", [])}
        bad_fields = sorted(indexed.intersection(HIGH_CARDINALITY_FIELDS))
        if bad_fields:
            findings.append(_make_finding(
                "SIEM-007", file_path, "siem.cardinality_guardrails.fields",
                f"Unbounded high-cardinality fields configured as indexed labels/LowCardinality: {bad_fields}.",
            ))

    # --- SIEM-008: Retention legal-hold & WORM lock ---
    ret = siem.get("retention_governance")
    if isinstance(ret, dict):
        if ret.get("legal_hold_enabled") is not True:
            findings.append(_make_finding(
                "SIEM-008", file_path, "siem.retention_governance.legal_hold",
                "Legal-hold override capability is missing on forensic SIEM archives.",
            ))
        worm_days = ret.get("worm_lock_days", 0)
        if not isinstance(worm_days, (int, float)) or worm_days < 365:
            findings.append(_make_finding(
                "SIEM-008", file_path, "siem.retention_governance.worm",
                f"Compliance WORM retention lock ({worm_days} days) is below 365-day PCI-DSS 4.0 / forensic baseline.",
            ))
        if ret.get("dual_control_retention_change") is False:
            findings.append(_make_finding(
                "SIEM-008", file_path, "siem.retention_governance.dual_control",
                "Single admin can shorten retention without dual-control approval.",
            ))

    # --- SIEM-009: Hot-tier cost/ingest quota circuit breakers ---
    quotas = siem.get("hot_tier_quotas")
    if isinstance(quotas, dict):
        if quotas.get("per_tenant_daily_gb_quota") is None or (quotas.get("per_tenant_daily_gb_quota") or 0) <= 0:
            findings.append(_make_finding(
                "SIEM-009", file_path, "siem.hot_tier_quotas",
                "Missing per-tenant daily hot-tier ingestion quota (EDoS cost runaway risk).",
            ))
        if quotas.get("cost_anomaly_circuit_breaker_enabled") is not True:
            findings.append(_make_finding(
                "SIEM-009", file_path, "siem.hot_tier_quotas.circuit_breaker",
                "Hot-tier ingestion spike circuit breaker / cold-spillover gate is disabled.",
            ))

    # --- SIEM-010: MITRE ATT&CK coverage & automated rule tests ---
    cov = siem.get("detection_coverage")
    if isinstance(cov, dict):
        covered = {str(t).lower() for t in cov.get("mitre_tactics_covered", [])}
        missing_tactics = sorted(REQUIRED_MITRE_TACTICS - covered)
        if missing_tactics:
            findings.append(_make_finding(
                "SIEM-010", file_path, "siem.detection_coverage.mitre",
                f"Detection-as-Code bundle lacks coverage for critical MITRE ATT&CK tactics: {missing_tactics}.",
            ))
        if cov.get("automated_rule_unit_tests_enforced") is False:
            findings.append(_make_finding(
                "SIEM-010", file_path, "siem.detection_coverage.tests",
                "CI/CD does not enforce automated positive/negative unit tests on Sigma detection rules.",
            ))

    # --- SIEM-011: Ingestion edge transport security ---
    for tr in siem.get("ingestion_transports", []):
        if not isinstance(tr, dict):
            continue
        tname = str(tr.get("name", tr.get("protocol", "transport")))
        proto = str(tr.get("protocol", "")).lower()
        tls_on = tr.get("tls_enabled")
        auth_mode = str(tr.get("auth_mode", "")).lower()
        if proto in ("udp_syslog", "syslog_udp", "tcp_syslog_plain", "http_otlp") or tls_on is False:
            findings.append(_make_finding(
                "SIEM-011", file_path, f"siem.transport.{tname}",
                f"Ingestion transport '{tname}' ({proto}) uses unencrypted plaintext transport.",
            ))
        if proto == "kafka" and auth_mode not in ("sasl_ssl", "mtls", "ssl_mtls"):
            findings.append(_make_finding(
                "SIEM-011", file_path, f"siem.transport.{tname}",
                f"Kafka telemetry transport '{tname}' uses weak auth_mode='{auth_mode or 'none'}' instead of SASL_SSL/mTLS.",
            ))

    # --- SIEM-012: Threat-Intel / enrichment feed integrity ---
    for feed in siem.get("threat_intel_feeds", []):
        if not isinstance(feed, dict):
            continue
        fname = str(feed.get("name", "ti_feed"))
        furl = str(feed.get("url", ""))
        if furl.lower().startswith("http://") or feed.get("checksum_verified") is not True:
            findings.append(_make_finding(
                "SIEM-012", file_path, f"siem.threat_intel.{fname}",
                f"Threat-intel feed '{fname}' uses plaintext HTTP or omits cryptographic checksum/signature verification.",
            ))

    # --- SIEM-013: SOAR auto-remediation blast-radius guardrails ---
    for pb in siem.get("soar_playbooks", []):
        if not isinstance(pb, dict):
            continue
        pname = str(pb.get("name", "playbook"))
        actions = {str(a).lower() for a in pb.get("actions", [])}
        if actions.intersection(DESTRUCTIVE_SOAR_ACTIONS):
            max_t = pb.get("max_targets_per_hour")
            tier0_approval = pb.get("tier0_human_approval_required")
            if max_t is None or (isinstance(max_t, (int, float)) and (max_t <= 0 or max_t > 50)):
                findings.append(_make_finding(
                    "SIEM-013", file_path, f"siem.soar_playbook.{pname}",
                    f"Destructive SOAR playbook '{pname}' lacks safe max_targets_per_hour cap (<= 50).",
                ))
            if tier0_approval is not True:
                findings.append(_make_finding(
                    "SIEM-013", file_path, f"siem.soar_playbook.{pname}",
                    f"Destructive SOAR playbook '{pname}' omits Tier-0 human-in-the-loop approval guardrail.",
                ))

    # --- SIEM-014: OCSF / ECS schema contract enforcement ---
    sch = siem.get("schema_governance")
    if isinstance(sch, dict):
        std = str(sch.get("standard", "")).upper()
        if std not in ("OCSF", "ECS") or sch.get("strict_validation_enabled") is not True:
            findings.append(_make_finding(
                "SIEM-014", file_path, "siem.schema_governance",
                f"Telemetry normalization omits strict OCSF/ECS schema contract enforcement (standard='{std or 'none'}').",
            ))

    # --- SIEM-015: Detection engine heartbeat & dead-man's-switch canary ---
    hb = siem.get("heartbeat_canary")
    if isinstance(hb, dict):
        interval = hb.get("interval_minutes")
        if hb.get("enabled") is not True or hb.get("dead_mans_switch_alert") is not True:
            findings.append(_make_finding(
                "SIEM-015", file_path, "siem.heartbeat_canary",
                "Synthetic canary event emitter or dead-man's-switch alert is disabled.",
            ))
        elif interval is None or (isinstance(interval, (int, float)) and interval > 15):
            findings.append(_make_finding(
                "SIEM-015", file_path, "siem.heartbeat_canary.interval",
                f"Canary heartbeat interval ({interval}m) exceeds 15-minute detection liveness SLA.",
            ))

    return findings


def audit_file(path: Path) -> list[Finding]:
    suffix = path.suffix.lower()
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []

    if suffix in (".yml", ".yaml"):
        return audit_sigma_yaml(text, str(path))
    if suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return []
        if isinstance(data, dict):
            return audit_siem_pipeline_json(data, str(path))
    return []


def audit_target(target: Path) -> list[Finding]:
    findings: list[Finding] = []
    if target.is_file():
        return audit_file(target)
    if not target.is_dir():
        return findings

    supported = {".yml", ".yaml", ".json"}
    for fpath in sorted(target.rglob("*")):
        if fpath.is_file() and fpath.suffix.lower() in supported:
            findings.extend(audit_file(fpath))
    return findings


def build_report(target: Path, findings: list[Finding]) -> dict[str, Any]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "pack": PRODUCT_PACK,
        "target": str(target),
        "rules_total": len(RULES),
        "findings_total": len(findings),
        "severity_counts": counts,
        "findings": [asdict(f) for f in findings],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="High-Volume SIEM Pipeline Integrity Auditor (SIEM-001..015 | LS-115 ($799))"
    )
    parser.add_argument("--target", required=True, help="File or directory to audit")
    parser.add_argument("--json", dest="json_out", help="Write JSON report to path")
    parser.add_argument("--fail-on", default="HIGH", choices=list(SEVERITY_ORDER.keys()))
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"[ERROR] Target path does not exist: {target}", file=sys.stderr)
        return 2

    findings = audit_target(target)
    report = build_report(target, findings)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
