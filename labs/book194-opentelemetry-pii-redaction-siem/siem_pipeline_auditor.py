#!/usr/bin/env python3
"""SIEM Ingestion Pipeline, OCSF/ECS Normalization & WORM Archival Auditor.

Deterministic zero-dependency audit engine implementing rules SIEMENG-001
through SIEMENG-020, aligned with tool_236 and LS-100 ($699).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any

TOOL_ID = "tool_236"
PRODUCT_SKU = "LS-100"
PRODUCT_PRICE = "$699"

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}

ANSI_ESCAPE_PATTERN = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
ENCODED_CRLF_PATTERN = re.compile(r"%0[da]", re.IGNORECASE)
JSON_SMUGGLING_PATTERN = re.compile(
    r'(?:\\r|\\n|\r|\n)\s*\{[^}]*"(?:severity|level|user|admin|event)"',
    re.IGNORECASE,
)

ALLOWED_SCHEMAS: frozenset[str] = frozenset({"ocsf", "ecs"})
ALLOWED_DIGEST_ALGORITHMS: frozenset[str] = frozenset(
    {"SHA-256", "SHA-384", "SHA-512", "SHA256", "SHA384", "SHA512"}
)
SOC_PRIVILEGED_ROLES: frozenset[str] = frozenset(
    {"soc_admin", "siem_admin", "secops_lead", "incident_commander"}
)
REQUIRED_COVERAGE_DOMAINS: tuple[str, ...] = (
    "iam_privilege_escalation",
    "cloudtrail_tamper",
    "secret_exfiltration",
    "lateral_movement",
)
COVERAGE_ALIASES: dict[str, str] = {
    "audit_log_tamper": "cloudtrail_tamper",
    "cloudtrail_tampering": "cloudtrail_tamper",
    "secret_exfil": "secret_exfiltration",
    "credential_exfiltration": "secret_exfiltration",
    "privilege_escalation": "iam_privilege_escalation",
}

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "SIEMENG-001": {
        "severity": "HIGH",
        "title": "SIEM ingestion missing OCSF or ECS canonical schema normalization",
        "compliance": ["SOC2-CC7.2", "PCI-DSS-4.0-Req10"],
    },
    "SIEMENG-002": {
        "severity": "HIGH",
        "title": "Missing strict UTC RFC3339 timestamp normalization or excessive clock skew",
        "compliance": ["PCI-DSS-4.0-Req10.6", "SOC2-CC7.2"],
    },
    "SIEMENG-003": {
        "severity": "HIGH",
        "title": "Missing CRLF, ANSI escape, or JSON smuggling log-injection sanitizer",
        "compliance": ["SOC2-CC7.2", "OWASP-Logging"],
    },
    "SIEMENG-004": {
        "severity": "CRITICAL",
        "title": "Raw CRLF, ANSI escape, or log-forging payload detected in SIEM events",
        "compliance": ["PCI-DSS-4.0-Req10", "SOC2-CC7.2"],
    },
    "SIEMENG-005": {
        "severity": "MEDIUM",
        "title": "Missing Dead-Letter Queue (DLQ) for malformed or schema-rejected events",
        "compliance": ["SOC2-A1.2", "PCI-DSS-4.0-Req10"],
    },
    "SIEMENG-006": {
        "severity": "CRITICAL",
        "title": "Audit archive missing WORM / S3 Object Lock Compliance Mode",
        "compliance": ["PCI-DSS-4.0-Req10.3", "HIPAA-164.312(c)", "SOC2-CC7.2"],
    },
    "SIEMENG-007": {
        "severity": "HIGH",
        "title": "Log retention below compliance floor (< 90d hot or < 365d cold)",
        "compliance": ["PCI-DSS-4.0-Req10.5", "HIPAA-164.316(b)"],
    },
    "SIEMENG-008": {
        "severity": "HIGH",
        "title": "SIEM archive or index storage missing customer-managed KMS (CMK) encryption",
        "compliance": ["GDPR-Art32", "HIPAA-164.312(a)", "PCI-DSS-4.0-Req3"],
    },
    "SIEMENG-009": {
        "severity": "HIGH",
        "title": "Overly broad wildcard RBAC index access granted to non-SOC roles",
        "compliance": ["SOC2-CC6.1", "PCI-DSS-4.0-Req7"],
    },
    "SIEMENG-010": {
        "severity": "CRITICAL",
        "title": "Multi-tenant SIEM missing strict tenant index isolation or field-level security",
        "compliance": ["GDPR-Art32", "SOC2-CC6.1"],
    },
    "SIEMENG-011": {
        "severity": "HIGH",
        "title": "Missing ingestion-lag or collector drop-rate watchdog alert",
        "compliance": ["SOC2-CC7.2", "PCI-DSS-4.0-Req10.2"],
    },
    "SIEMENG-012": {
        "severity": "MEDIUM",
        "title": "Production detection rules missing MITRE ATT&CK tactic mapping",
        "compliance": ["SOC2-CC7.2"],
    },
    "SIEMENG-013": {
        "severity": "HIGH",
        "title": "Missing core threat detection coverage across critical control domains",
        "compliance": ["SOC2-CC7.2", "PCI-DSS-4.0-Req10.4"],
    },
    "SIEMENG-014": {
        "severity": "MEDIUM",
        "title": "Detection rules lacking alert deduplication or throttling guardrails",
        "compliance": ["SOC2-CC7.3"],
    },
    "SIEMENG-015": {
        "severity": "MEDIUM",
        "title": "Detection-as-code pipeline lacking CI/CD unit or replay tests",
        "compliance": ["SOC2-CC8.1"],
    },
    "SIEMENG-016": {
        "severity": "HIGH",
        "title": "SIEM ingestion or API tokens exceeding 90-day rotation or holding wildcard scopes",
        "compliance": ["SOC2-CC6.1", "PCI-DSS-4.0-Req8"],
    },
    "SIEMENG-017": {
        "severity": "HIGH",
        "title": "SOAR or alert webhook sink missing HTTPS or TLS certificate verification",
        "compliance": ["PCI-DSS-4.0-Req4", "GDPR-Art32"],
    },
    "SIEMENG-018": {
        "severity": "MEDIUM",
        "title": "Uncapped daily SIEM ingest budget or missing cardinality drop-filter",
        "compliance": ["SOC2-A1.2"],
    },
    "SIEMENG-019": {
        "severity": "HIGH",
        "title": "Archived log batches missing cryptographic hash-chaining integrity verification",
        "compliance": ["PCI-DSS-4.0-Req10.3", "SOC2-CC7.2"],
    },
    "SIEMENG-020": {
        "severity": "HIGH",
        "title": "Missing audit trail for SIEM administrator queries and detection rule edits",
        "compliance": ["PCI-DSS-4.0-Req10.2", "SOC2-CC7.2"],
    },
}


@dataclass(frozen=True)
class SiemPipelineFinding:
    """Single deterministic finding produced by tool_236 / LS-100."""

    rule_id: str
    severity: str
    title: str
    location: str
    remediation: str
    compliance_tags: list[str] = field(default_factory=list)
    tool_ref: str = f"{PRODUCT_SKU}:{TOOL_ID}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def sanitize_log_message(message: str) -> str:
    """Strip ANSI escape sequences and neutralize CRLF/control characters."""
    cleaned = ANSI_ESCAPE_PATTERN.sub("", message)
    cleaned = cleaned.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    cleaned = ENCODED_CRLF_PATTERN.sub(" ", cleaned)
    return cleaned


def compute_batch_chain_digest(
    previous_digest: str, batch_records: list[dict[str, Any]]
) -> str:
    """Compute SHA-256 hash-chain digest linking an archive batch to its predecessor."""
    canonical = json.dumps(batch_records, sort_keys=True, separators=(",", ":"))
    payload = f"{previous_digest}:{canonical}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_batch_chain(
    genesis_digest: str,
    batches: list[tuple[list[dict[str, Any]], str]],
) -> bool:
    """Verify cryptographic continuity across a sequence of archived log batches."""
    current = genesis_digest
    for records, expected_digest in batches:
        computed = compute_batch_chain_digest(current, records)
        if computed != expected_digest:
            return False
        current = computed
    return True


def _contains_log_injection(text: str) -> bool:
    if "\r" in text or "\n" in text:
        return True
    if ANSI_ESCAPE_PATTERN.search(text):
        return True
    if ENCODED_CRLF_PATTERN.search(text):
        return True
    if JSON_SMUGGLING_PATTERN.search(text):
        return True
    return False


class SiemPipelineAuditor:
    """Audits SIEM ingestion, normalization, archival, RBAC, and detections."""

    def _make_finding(
        self, rule_id: str, location: str, remediation: str
    ) -> SiemPipelineFinding:
        meta = RULE_CATALOG[rule_id]
        return SiemPipelineFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            location=location,
            remediation=remediation,
            compliance_tags=list(meta["compliance"]),
        )

    def audit(
        self,
        siem_config: dict[str, Any] | None,
        ingested_events: list[dict[str, Any]] | None = None,
    ) -> list[SiemPipelineFinding]:
        cfg = siem_config or {}
        events = list(ingested_events or []) + list(cfg.get("sample_events") or [])
        findings: list[SiemPipelineFinding] = []

        self._check_ingestion(cfg, events, findings)
        self._check_archive_retention_encryption(cfg, findings)
        self._check_rbac_and_tenancy(cfg, findings)
        self._check_monitoring_and_finops(cfg, findings)
        self._check_detections(cfg, findings)
        self._check_auth_sinks_and_audit(cfg, findings)

        unique: dict[tuple[str, str], SiemPipelineFinding] = {}
        for item in findings:
            unique[(item.rule_id, item.location)] = item

        return sorted(
            unique.values(),
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.location),
        )

    def _check_ingestion(
        self,
        cfg: dict[str, Any],
        events: list[dict[str, Any]],
        findings: list[SiemPipelineFinding],
    ) -> None:
        ing = cfg.get("ingestion") or {}

        # SIEMENG-001: OCSF or ECS normalization
        norm = ing.get("normalization") or {}
        schema = str(norm.get("schema", "")).strip().lower()
        if not bool(norm.get("enabled", False)) or schema not in ALLOWED_SCHEMAS:
            findings.append(
                self._make_finding(
                    "SIEMENG-001",
                    "ingestion.normalization",
                    "Enable canonical OCSF or ECS schema normalization at SIEM ingestion.",
                )
            )

        # SIEMENG-002: Strict UTC RFC3339 & clock skew bound
        ts = ing.get("timestamp") or {}
        skew = ts.get("max_clock_skew_seconds")
        skew_ok = isinstance(skew, (int, float)) and not isinstance(skew, bool) and 0 < skew <= 300
        if not bool(ts.get("utc_rfc3339_enforced", False)) or not skew_ok:
            findings.append(
                self._make_finding(
                    "SIEMENG-002",
                    "ingestion.timestamp",
                    "Enforce UTC RFC3339 timestamps and cap max_clock_skew_seconds <= 300.",
                )
            )

        # SIEMENG-003: Log-injection sanitizer controls
        san = ing.get("sanitization") or {}
        if not (
            bool(san.get("strip_crlf", False))
            and bool(san.get("strip_ansi", False))
            and bool(san.get("prevent_json_smuggling", False))
        ):
            findings.append(
                self._make_finding(
                    "SIEMENG-003",
                    "ingestion.sanitization",
                    "Enable CRLF, ANSI escape, and JSON-smuggling sanitizers before indexing.",
                )
            )

        # SIEMENG-004: Raw CRLF / log-forging payload detected in ingested events
        for idx, evt in enumerate(events):
            if isinstance(evt, str):
                if _contains_log_injection(evt):
                    findings.append(
                        self._make_finding(
                            "SIEMENG-004",
                            f"ingested_events[{idx}]",
                            "Sanitize CRLF, ANSI escapes, and forged event delimiters before SIEM ingestion.",
                        )
                    )
            elif isinstance(evt, dict):
                for field_name, val in evt.items():
                    if isinstance(val, str) and _contains_log_injection(val):
                        findings.append(
                            self._make_finding(
                                "SIEMENG-004",
                                f"ingested_events[{idx}].{field_name}",
                                "Strip raw CRLF/ANSI log-injection sequences from event fields.",
                            )
                        )
                        break

        # SIEMENG-005: Dead-Letter Queue (DLQ)
        dlq = ing.get("dlq") or {}
        if not bool(dlq.get("enabled", False)) or not str(dlq.get("destination", "")).strip():
            findings.append(
                self._make_finding(
                    "SIEMENG-005",
                    "ingestion.dlq",
                    "Configure an encrypted Dead-Letter Queue destination for malformed events.",
                )
            )

    def _check_archive_retention_encryption(
        self, cfg: dict[str, Any], findings: list[SiemPipelineFinding]
    ) -> None:
        archive = cfg.get("archive") or {}
        retention = cfg.get("retention") or {}
        enc = cfg.get("encryption") or {}

        # SIEMENG-006: WORM / S3 Object Lock Compliance Mode
        lock_mode = str(archive.get("object_lock_mode", "")).strip().upper()
        if not bool(archive.get("worm_enabled", False)) or lock_mode != "COMPLIANCE":
            findings.append(
                self._make_finding(
                    "SIEMENG-006",
                    "archive.object_lock_mode",
                    "Enable WORM archival with S3 Object Lock COMPLIANCE mode (not GOVERNANCE).",
                )
            )

        # SIEMENG-007: Retention compliance floor (>= 90d hot, >= 365d cold)
        hot_days = retention.get("hot_days", 0)
        cold_days = retention.get("cold_days", 0)
        hot_ok = isinstance(hot_days, (int, float)) and not isinstance(hot_days, bool) and hot_days >= 90
        cold_ok = isinstance(cold_days, (int, float)) and not isinstance(cold_days, bool) and cold_days >= 365
        if not (hot_ok and cold_ok):
            findings.append(
                self._make_finding(
                    "SIEMENG-007",
                    "retention",
                    "Set hot searchable retention >= 90 days and immutable cold archive >= 365 days.",
                )
            )

        # SIEMENG-008: Customer-Managed KMS (CMK) encryption
        arch_cmk = str(enc.get("archive_kms_mode", "")).upper() == "CMK" and bool(
            str(enc.get("archive_kms_key_id", "")).strip()
        )
        idx_cmk = str(enc.get("index_kms_mode", "")).upper() == "CMK" and bool(
            str(enc.get("index_kms_key_id", "")).strip()
        )
        if not (arch_cmk and idx_cmk):
            findings.append(
                self._make_finding(
                    "SIEMENG-008",
                    "encryption",
                    "Encrypt both SIEM indexes and WORM archives with customer-managed KMS keys (CMK).",
                )
            )

        # SIEMENG-019: Cryptographic hash-chaining on archived log batches
        digest_alg = str(archive.get("digest_algorithm", "")).strip().upper()
        if not bool(archive.get("hash_chaining_enabled", False)) or digest_alg not in ALLOWED_DIGEST_ALGORITHMS:
            findings.append(
                self._make_finding(
                    "SIEMENG-019",
                    "archive.hash_chaining_enabled",
                    "Enable SHA-256/SHA-512 cryptographic hash-chaining on archived log batches.",
                )
            )

    def _check_rbac_and_tenancy(
        self, cfg: dict[str, Any], findings: list[SiemPipelineFinding]
    ) -> None:
        rbac = cfg.get("rbac") or {}
        roles = rbac.get("roles") or []

        # SIEMENG-009: Wildcard index access granted to non-SOC roles
        for role in roles:
            if not isinstance(role, dict):
                continue
            r_name = str(role.get("name", "unnamed"))
            is_soc = bool(role.get("is_soc_role", False)) or (
                r_name.lower() in SOC_PRIVILEGED_ROLES
            )
            patterns = [str(p).strip() for p in (role.get("index_patterns") or [])]
            has_wildcard = any(p in {"*", "*:*", "all", "logs-*"} for p in patterns)
            if not is_soc and has_wildcard:
                findings.append(
                    self._make_finding(
                        "SIEMENG-009",
                        f"rbac.roles.{r_name}",
                        "Scope non-SOC SIEM roles to explicit index prefixes instead of wildcard '*'.",
                    )
                )

        # SIEMENG-010: Multi-tenant isolation and field-level security
        mt = cfg.get("multi_tenant") or {}
        if bool(mt.get("enabled", True)):
            if not (
                bool(mt.get("tenant_index_isolation", False))
                and bool(mt.get("field_level_security", False))
            ):
                findings.append(
                    self._make_finding(
                        "SIEMENG-010",
                        "multi_tenant",
                        "Enforce per-tenant index isolation and field-level security (FLS) across shared SIEM clusters.",
                    )
                )

    def _check_monitoring_and_finops(
        self, cfg: dict[str, Any], findings: list[SiemPipelineFinding]
    ) -> None:
        mon = cfg.get("monitoring") or {}
        max_lag = mon.get("max_lag_seconds")
        lag_ok = isinstance(max_lag, (int, float)) and not isinstance(max_lag, bool) and 0 < max_lag <= 300

        # SIEMENG-011: Ingestion-lag and drop-rate watchdog alerts
        if not (
            bool(mon.get("ingestion_lag_alert_enabled", False))
            and lag_ok
            and bool(mon.get("drop_rate_alert_enabled", False))
        ):
            findings.append(
                self._make_finding(
                    "SIEMENG-011",
                    "monitoring",
                    "Configure watchdog alerts for ingestion lag (<= 300s) and collector drop rate.",
                )
            )

        # SIEMENG-018: Daily ingest budget & cardinality drop-filter
        finops = cfg.get("finops") or {}
        cap_gb = finops.get("daily_ingest_cap_gb")
        cap_ok = isinstance(cap_gb, (int, float)) and not isinstance(cap_gb, bool) and cap_gb > 0
        if not (cap_ok and bool(finops.get("cardinality_drop_filter_enabled", False))):
            findings.append(
                self._make_finding(
                    "SIEMENG-018",
                    "finops",
                    "Enforce a daily ingest budget cap and cardinality drop-filter to prevent FinOps DoS.",
                )
            )

    def _check_detections(
        self, cfg: dict[str, Any], findings: list[SiemPipelineFinding]
    ) -> None:
        det = cfg.get("detections") or {}
        rules = det.get("rules") or []
        active_rules = [
            r for r in rules if isinstance(r, dict) and bool(r.get("enabled", True))
        ]

        # SIEMENG-012: MITRE ATT&CK high-level tactic mapping on production rules
        if not active_rules:
            findings.append(
                self._make_finding(
                    "SIEMENG-012",
                    "detections.rules",
                    "Define production detection rules mapped to high-level MITRE ATT&CK tactics.",
                )
            )
        else:
            for rule in active_rules:
                r_id = str(rule.get("id") or rule.get("name") or "unnamed")
                tactic = str(rule.get("mitre_tactic", "")).strip()
                if not tactic:
                    findings.append(
                        self._make_finding(
                            "SIEMENG-012",
                            f"detections.rules.{r_id}",
                            "Attach a high-level MITRE ATT&CK tactic label to every production rule.",
                        )
                    )

        # SIEMENG-013: Core detection coverage
        covered: set[str] = set()
        for rule in active_rules:
            cat = str(rule.get("category", "")).strip().lower()
            if cat:
                covered.add(COVERAGE_ALIASES.get(cat, cat))
        for raw_cat in det.get("coverage_categories") or []:
            norm_cat = str(raw_cat).strip().lower()
            covered.add(COVERAGE_ALIASES.get(norm_cat, norm_cat))

        missing_domains = [d for d in REQUIRED_COVERAGE_DOMAINS if d not in covered]
        if missing_domains:
            findings.append(
                self._make_finding(
                    "SIEMENG-013",
                    "detections.coverage",
                    f"Add verified detection rules covering: {', '.join(missing_domains)}.",
                )
            )

        # SIEMENG-014: Alert deduplication / throttling
        default_dedup = det.get("default_dedup_window_seconds", 0)
        has_default_dedup = (
            isinstance(default_dedup, (int, float))
            and not isinstance(default_dedup, bool)
            and default_dedup > 0
        )
        for rule in active_rules:
            r_id = str(rule.get("id") or rule.get("name") or "unnamed")
            r_dedup = rule.get("dedup_window_seconds", 0)
            r_throttle = bool(rule.get("throttle_enabled", False))
            r_dedup_ok = (
                isinstance(r_dedup, (int, float))
                and not isinstance(r_dedup, bool)
                and r_dedup > 0
            )
            if not (r_dedup_ok or r_throttle or has_default_dedup):
                findings.append(
                    self._make_finding(
                        "SIEMENG-014",
                        f"detections.rules.{r_id}",
                        "Configure alert deduplication window or throttling to prevent SOC alert fatigue.",
                    )
                )

        # SIEMENG-015: CI/CD unit / replay test coverage
        ci_enabled = bool(det.get("ci_replay_tests_enabled", False))
        if not ci_enabled:
            findings.append(
                self._make_finding(
                    "SIEMENG-015",
                    "detections.ci_replay_tests_enabled",
                    "Require automated unit/replay detection test execution in CI/CD before deployment.",
                )
            )
        else:
            for rule in active_rules:
                r_id = str(rule.get("id") or rule.get("name") or "unnamed")
                t_count = rule.get("unit_test_count", 0)
                if not (isinstance(t_count, int) and not isinstance(t_count, bool) and t_count >= 1):
                    findings.append(
                        self._make_finding(
                            "SIEMENG-015",
                            f"detections.rules.{r_id}",
                            "Add at least one positive/negative replay test case for each detection rule.",
                        )
                    )

    def _check_auth_sinks_and_audit(
        self, cfg: dict[str, Any], findings: list[SiemPipelineFinding]
    ) -> None:
        # SIEMENG-016: Token rotation & least-privilege scopes
        tokens = (cfg.get("auth") or {}).get("tokens") or []
        if not tokens:
            findings.append(
                self._make_finding(
                    "SIEMENG-016",
                    "auth.tokens",
                    "Define scoped SIEM ingestion/API tokens with automated rotation <= 90 days.",
                )
            )
        for tok in tokens:
            if not isinstance(tok, dict):
                continue
            t_name = str(tok.get("name", "unnamed"))
            rot = tok.get("rotation_days")
            rot_ok = isinstance(rot, (int, float)) and not isinstance(rot, bool) and 0 < rot <= 90
            scopes = [str(s).strip().lower() for s in (tok.get("scopes") or [])]
            broad_scope = not scopes or any(s in {"*", "admin:*", "admin:all", "all"} for s in scopes)
            if not rot_ok or broad_scope:
                findings.append(
                    self._make_finding(
                        "SIEMENG-016",
                        f"auth.tokens.{t_name}",
                        "Enforce <= 90-day token rotation and least-privilege ingestion/query scopes.",
                    )
                )

        # SIEMENG-017: Alert sink HTTPS & TLS verification
        sinks = cfg.get("alert_sinks") or []
        for sink in sinks:
            if not isinstance(sink, dict):
                continue
            s_name = str(sink.get("name", "unnamed"))
            url = str(sink.get("url", "")).strip().lower()
            tls_verify = bool(sink.get("tls_verify", False))
            if not url.startswith("https://") or not tls_verify:
                findings.append(
                    self._make_finding(
                        "SIEMENG-017",
                        f"alert_sinks.{s_name}",
                        "Use HTTPS endpoints with tls_verify: true on all SOAR/PagerDuty/Slack sinks.",
                    )
                )

        # SIEMENG-020: Admin query & rule modification audit trail
        audit_trail = cfg.get("audit_trail") or {}
        if not (
            bool(audit_trail.get("log_admin_queries", False))
            and bool(audit_trail.get("log_rule_changes", False))
        ):
            findings.append(
                self._make_finding(
                    "SIEMENG-020",
                    "audit_trail",
                    "Enable immutable audit logging for all SIEM admin queries and rule edits.",
                )
            )


def build_secure_siem_baseline_config() -> dict[str, Any]:
    """Return a compliant reference SIEM pipeline configuration."""
    return {
        "ingestion": {
            "normalization": {"enabled": True, "schema": "ocsf", "version": "1.3.0"},
            "timestamp": {"utc_rfc3339_enforced": True, "max_clock_skew_seconds": 60},
            "sanitization": {
                "strip_crlf": True,
                "strip_ansi": True,
                "prevent_json_smuggling": True,
            },
            "dlq": {
                "enabled": True,
                "destination": "s3://secops-siem-dlq-encrypted/malformed/",
            },
        },
        "archive": {
            "worm_enabled": True,
            "object_lock_mode": "COMPLIANCE",
            "hash_chaining_enabled": True,
            "digest_algorithm": "SHA-256",
        },
        "retention": {"hot_days": 90, "cold_days": 365},
        "encryption": {
            "archive_kms_mode": "CMK",
            "archive_kms_key_id": "arn:aws:kms:us-east-1:111122223333:key/archive-cmk",
            "index_kms_mode": "CMK",
            "index_kms_key_id": "arn:aws:kms:us-east-1:111122223333:key/index-cmk",
        },
        "rbac": {
            "roles": [
                {
                    "name": "soc_admin",
                    "is_soc_role": True,
                    "index_patterns": ["*"],
                },
                {
                    "name": "app_developer",
                    "is_soc_role": False,
                    "index_patterns": ["app-checkout-*"],
                },
            ]
        },
        "multi_tenant": {
            "enabled": True,
            "tenant_index_isolation": True,
            "field_level_security": True,
        },
        "monitoring": {
            "ingestion_lag_alert_enabled": True,
            "max_lag_seconds": 120,
            "drop_rate_alert_enabled": True,
        },
        "finops": {
            "daily_ingest_cap_gb": 500,
            "cardinality_drop_filter_enabled": True,
        },
        "detections": {
            "ci_replay_tests_enabled": True,
            "default_dedup_window_seconds": 300,
            "rules": [
                {
                    "id": "det-iam-priv-esc",
                    "enabled": True,
                    "category": "iam_privilege_escalation",
                    "mitre_tactic": "Privilege Escalation",
                    "dedup_window_seconds": 300,
                    "unit_test_count": 3,
                },
                {
                    "id": "det-audit-tamper",
                    "enabled": True,
                    "category": "cloudtrail_tamper",
                    "mitre_tactic": "Defense Evasion",
                    "dedup_window_seconds": 60,
                    "unit_test_count": 2,
                },
                {
                    "id": "det-secret-exfil",
                    "enabled": True,
                    "category": "secret_exfiltration",
                    "mitre_tactic": "Exfiltration",
                    "dedup_window_seconds": 300,
                    "unit_test_count": 2,
                },
                {
                    "id": "det-lateral-move",
                    "enabled": True,
                    "category": "lateral_movement",
                    "mitre_tactic": "Lateral Movement",
                    "dedup_window_seconds": 300,
                    "unit_test_count": 2,
                },
            ],
        },
        "auth": {
            "tokens": [
                {
                    "name": "otel-gateway-ingest",
                    "rotation_days": 30,
                    "scopes": ["ingest:ocsf:write"],
                }
            ]
        },
        "alert_sinks": [
            {
                "name": "soar-webhook",
                "url": "https://soar.internal.example/hooks/siem",
                "tls_verify": True,
            }
        ],
        "audit_trail": {
            "log_admin_queries": True,
            "log_rule_changes": True,
        },
    }
