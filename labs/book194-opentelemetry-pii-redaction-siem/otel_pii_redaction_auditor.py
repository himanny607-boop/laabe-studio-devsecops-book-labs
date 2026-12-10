#!/usr/bin/env python3
"""OpenTelemetry Collector PII Redaction & Telemetry Security Auditor.

Deterministic zero-dependency audit engine implementing rules OTELPII-001
through OTELPII-020, aligned with LS-111 (OpenTelemetryPIIAndLogRedactionGuard
Pro) and tool_231.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

TOOL_ID = "tool_231"
PRODUCT_SKU = "LS-111"
PRODUCT_NAME = "OpenTelemetryPIIAndLogRedactionGuard Pro"

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}

# Deterministic pattern matchers for telemetry canary inspection
SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
PAN_CANDIDATE_PATTERN = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
JWT_PATTERN = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b"
)
BEARER_PATTERN = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}", re.IGNORECASE)
CLOUD_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "github_token",
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
        ),
    ),
    (
        "stripe_key",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    ),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
        ),
    ),
)
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_PATTERN = re.compile(
    r"(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)"
)
IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HMAC_PSEUDONYM_PATTERN = re.compile(
    r"^(?:hmac|hmac[-_]sha256):[0-9a-fA-F]{32,64}$"
)
REDACTED_MARKERS = (
    "[REDACTED]",
    "<REDACTED>",
    "***",
    "REDACTED",
    "****",
)

SENSITIVE_BAGGAGE_TOKENS: tuple[str, ...] = (
    "email",
    "ssn",
    "social_security",
    "phone",
    "mobile",
    "user_id",
    "userid",
    "session",
    "token",
    "auth",
    "password",
    "passwd",
    "pan",
    "card",
    "credit",
    "dob",
    "birth",
    "patient",
    "mrn",
    "pii",
    "phi",
    "secret",
    "address",
    "ip_address",
    "client_ip",
)

HIGH_CARDINALITY_METRIC_KEYS: frozenset[str] = frozenset(
    {
        "user_id",
        "user.id",
        "session_id",
        "session.id",
        "request_id",
        "request.id",
        "http.request.id",
        "trace_id",
        "trace.id",
        "span_id",
        "span.id",
        "correlation_id",
        "client.address",
        "client_ip",
        "email",
        "user.email",
        "order_id",
        "uuid",
    }
)

GENAI_CONTENT_KEYS: frozenset[str] = frozenset(
    {
        "gen_ai.prompt",
        "gen_ai.completion",
        "gen_ai.content.prompt",
        "gen_ai.content.completion",
        "gen_ai.input.messages",
        "gen_ai.output.messages",
        "llm.prompts",
        "llm.completions",
    }
)

SQL_LITERAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:=|IN|LIKE)\s*'[^']{2,}'", re.IGNORECASE),
    re.compile(r"\bVALUES\s*\([^)]*'[^']{2,}'", re.IGNORECASE),
    re.compile(r"\bSET\s+[a-zA-Z0-9_.]+\s*=\s*'[^']{2,}'", re.IGNORECASE),
)

LOCAL_EXPORTER_PREFIXES: frozenset[str] = frozenset(
    {"debug", "logging", "nop", "file"}
)

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "OTELPII-001": {
        "severity": "CRITICAL",
        "title": "OTLP receiver missing TLS transport encryption",
        "compliance": ["PCI-DSS-4.0-Req4", "HIPAA-164.312(e)", "GDPR-Art32"],
    },
    "OTELPII-002": {
        "severity": "HIGH",
        "title": "OTLP receiver missing mTLS or bearer/OIDC authentication",
        "compliance": ["SOC2-CC6.1", "PCI-DSS-4.0-Req8", "GDPR-Art32"],
    },
    "OTELPII-003": {
        "severity": "HIGH",
        "title": "OTLP receiver bound to wildcard interface without auth guardrail",
        "compliance": ["SOC2-CC6.6", "PCI-DSS-4.0-Req1"],
    },
    "OTELPII-004": {
        "severity": "HIGH",
        "title": "Collector pipeline missing memory_limiter as first processor",
        "compliance": ["SOC2-A1.2"],
    },
    "OTELPII-005": {
        "severity": "CRITICAL",
        "title": "Pipeline missing redaction or OTTL transform PII processor",
        "compliance": ["GDPR-Art25", "HIPAA-SafeHarbor", "PCI-DSS-4.0-Req3"],
    },
    "OTELPII-006": {
        "severity": "HIGH",
        "title": "Redaction processor missing strict allowed_keys allow-list",
        "compliance": ["GDPR-Art5(1)(c)", "GDPR-Art25"],
    },
    "OTELPII-007": {
        "severity": "CRITICAL",
        "title": "Raw US Social Security Number detected in telemetry payload",
        "compliance": ["HIPAA-SafeHarbor", "GDPR-Art32", "SOC2-C1.1"],
    },
    "OTELPII-008": {
        "severity": "CRITICAL",
        "title": "Valid Luhn-checked payment card PAN detected in telemetry",
        "compliance": ["PCI-DSS-4.0-Req3", "PCI-DSS-4.0-Req10"],
    },
    "OTELPII-009": {
        "severity": "CRITICAL",
        "title": "Bearer token or JWT leaked in telemetry headers or logs",
        "compliance": ["SOC2-CC6.1", "PCI-DSS-4.0-Req8"],
    },
    "OTELPII-010": {
        "severity": "CRITICAL",
        "title": "Cloud credential or PEM private key leaked in telemetry",
        "compliance": ["SOC2-CC6.1", "GDPR-Art32"],
    },
    "OTELPII-011": {
        "severity": "HIGH",
        "title": "Unmasked email, phone, or IP PII without HMAC-SHA256 pseudonymization",
        "compliance": ["GDPR-Art25", "GDPR-Art32", "HIPAA-SafeHarbor"],
    },
    "OTELPII-012": {
        "severity": "HIGH",
        "title": "W3C baggage carrying sensitive PII or session keys across hops",
        "compliance": ["GDPR-Art5(1)(c)", "SOC2-CC6.7"],
    },
    "OTELPII-013": {
        "severity": "HIGH",
        "title": "Database instrumentation recording unparameterized SQL literals",
        "compliance": ["PCI-DSS-4.0-Req3", "GDPR-Art25"],
    },
    "OTELPII-014": {
        "severity": "HIGH",
        "title": "GenAI/LLM telemetry logging unredacted prompts or completions",
        "compliance": ["EU-AI-Act-Art10", "HIPAA-SafeHarbor", "GDPR-Art25"],
    },
    "OTELPII-015": {
        "severity": "HIGH",
        "title": "Production pipeline enables debug/logging exporter at detailed verbosity",
        "compliance": ["PCI-DSS-4.0-Req3", "SOC2-C1.1"],
    },
    "OTELPII-016": {
        "severity": "CRITICAL",
        "title": "Exporter missing TLS 1.2+/1.3 or disabling certificate verification",
        "compliance": ["PCI-DSS-4.0-Req4", "HIPAA-164.312(e)"],
    },
    "OTELPII-017": {
        "severity": "MEDIUM",
        "title": "Exporter missing bounded sending_queue or retry_on_failure controls",
        "compliance": ["SOC2-A1.2", "PCI-DSS-4.0-Req10"],
    },
    "OTELPII-018": {
        "severity": "MEDIUM",
        "title": "Unbounded high-cardinality metric attribute detected",
        "compliance": ["SOC2-A1.2"],
    },
    "OTELPII-019": {
        "severity": "MEDIUM",
        "title": "Pipeline missing batch processor or configured with excessive timeout",
        "compliance": ["SOC2-A1.2"],
    },
    "OTELPII-020": {
        "severity": "HIGH",
        "title": "Diagnostic extension (zpages/pprof/health_check) exposed publicly without auth",
        "compliance": ["SOC2-CC6.6", "PCI-DSS-4.0-Req1"],
    },
}


@dataclass(frozen=True)
class OtelPiiFinding:
    """Single deterministic audit finding produced by tool_231 / LS-111."""

    rule_id: str
    severity: str
    title: str
    location: str
    remediation: str
    compliance_tags: list[str] = field(default_factory=list)
    tool_ref: str = f"{PRODUCT_SKU}:{TOOL_ID}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def luhn_checksum_valid(raw_number: str) -> bool:
    """Verify payment card PAN candidate using the Luhn modulo-10 algorithm."""
    digits = re.sub(r"[ -]", "", raw_number)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def pseudonymize_hmac_sha256(value: str, secret_key: bytes | str) -> str:
    """Compute keyed HMAC-SHA256 pseudonym for deterministic privacy-safe joins."""
    key_bytes = secret_key.encode("utf-8") if isinstance(secret_key, str) else secret_key
    digest = hmac.new(key_bytes, value.strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()
    return f"hmac_sha256:{digest}"


def parse_duration_seconds(raw: Any) -> float | None:
    """Parse Go/OTel duration strings (e.g., '5s', '500ms', '2m') into seconds."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    text = str(raw).strip().lower()
    if not text:
        return None
    match = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|m|h)?", text)
    if not match:
        return None
    amount = float(match.group(1))
    unit = match.group(2) or "s"
    multiplier = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}[unit]
    return amount * multiplier


def _is_redacted_or_pseudonymized(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    upper = stripped.upper()
    if any(marker == upper or upper.startswith("[REDACTED") for marker in REDACTED_MARKERS):
        return True
    if HMAC_PSEUDONYM_PATTERN.match(stripped):
        return True
    return False


def _is_wildcard_endpoint(endpoint: str) -> bool:
    host_part = endpoint.strip().lower()
    for scheme in ("http://", "https://", "grpc://"):
        if host_part.startswith(scheme):
            host_part = host_part[len(scheme):]
    host_part = host_part.split("/", 1)[0]
    if host_part.startswith(":"):
        return True
    if host_part.startswith("[::]"):
        return True
    host = host_part.rsplit(":", 1)[0] if ":" in host_part else host_part
    return host in {"0.0.0.0", "::", "*"}


def _is_loopback_endpoint(endpoint: str) -> bool:
    host_part = endpoint.strip().lower()
    for scheme in ("http://", "https://", "grpc://"):
        if host_part.startswith(scheme):
            host_part = host_part[len(scheme):]
    host_part = host_part.split("/", 1)[0]
    if host_part.startswith("[::1]"):
        return True
    host = host_part.rsplit(":", 1)[0] if ":" in host_part else host_part
    return host in {"127.0.0.1", "localhost", "::1"}


def _iter_string_leaves(node: Any, path: str = "telemetry") -> Iterable[tuple[str, str, str]]:
    """Yield (path, leaf_key, string_value) across nested dicts and lists."""
    if isinstance(node, dict):
        for k, v in node.items():
            key_str = str(k)
            child_path = f"{path}.{key_str}"
            if isinstance(v, str):
                yield child_path, key_str, v
            else:
                yield from _iter_string_leaves(v, child_path)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            child_path = f"{path}[{idx}]"
            if isinstance(item, str):
                yield child_path, path.split(".")[-1], item
            else:
                yield from _iter_string_leaves(item, child_path)


def _parse_tls_min_version(raw: Any) -> float | None:
    if raw is None:
        return None
    text = str(raw).strip().upper().replace("TLSV", "").replace("TLS", "").strip()
    try:
        return float(text)
    except ValueError:
        return None


def _is_valid_non_loopback_ipv4(candidate: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(candidate)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_unspecified)


class OtelPiiRedactionAuditor:
    """Audits OpenTelemetry Collector configurations and telemetry payloads."""

    def __init__(self, production_mode: bool = True) -> None:
        self.production_mode = production_mode

    def _make_finding(
        self, rule_id: str, location: str, remediation: str
    ) -> OtelPiiFinding:
        meta = RULE_CATALOG[rule_id]
        return OtelPiiFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            location=location,
            remediation=remediation,
            compliance_tags=list(meta["compliance"]),
        )

    def audit(
        self,
        collector_config: dict[str, Any] | None,
        telemetry_samples: dict[str, Any] | None = None,
    ) -> list[OtelPiiFinding]:
        cfg = collector_config or {}
        samples = telemetry_samples or {}
        findings: list[OtelPiiFinding] = []

        self._check_otlp_receivers(cfg, findings)
        self._check_pipelines_and_processors(cfg, findings)
        self._check_exporters(cfg, findings)
        self._check_extensions(cfg, findings)
        self._check_telemetry_canaries(cfg, samples, findings)

        # Deduplicate deterministically by (rule_id, location)
        unique: dict[tuple[str, str], OtelPiiFinding] = {}
        for item in findings:
            unique[(item.rule_id, item.location)] = item

        return sorted(
            unique.values(),
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.location),
        )

    def _check_otlp_receivers(
        self, cfg: dict[str, Any], findings: list[OtelPiiFinding]
    ) -> None:
        receivers = cfg.get("receivers") or {}
        for rec_name, rec_cfg in receivers.items():
            if not str(rec_name).split("/")[0].startswith("otlp"):
                continue
            if not isinstance(rec_cfg, dict):
                continue
            protocols = rec_cfg.get("protocols") or {}
            if not isinstance(protocols, dict):
                continue
            for proto_name, proto_cfg in protocols.items():
                if not isinstance(proto_cfg, dict):
                    proto_cfg = {}
                loc = f"receivers.{rec_name}.protocols.{proto_name}"
                tls_cfg = proto_cfg.get("tls")
                auth_cfg = proto_cfg.get("auth")

                # OTELPII-001: TLS presence & cert/key check
                tls_missing_or_insecure = (
                    not isinstance(tls_cfg, dict)
                    or bool(tls_cfg.get("insecure", False))
                    or not tls_cfg.get("cert_file")
                    or not tls_cfg.get("key_file")
                )
                if tls_missing_or_insecure:
                    findings.append(
                        self._make_finding(
                            "OTELPII-001",
                            loc,
                            "Configure tls.cert_file and tls.key_file with insecure: false on OTLP receiver.",
                        )
                    )

                # OTELPII-002: mTLS or bearer/OIDC auth extension
                has_mtls = isinstance(tls_cfg, dict) and bool(tls_cfg.get("client_ca_file"))
                has_auth_ext = isinstance(auth_cfg, dict) and bool(auth_cfg.get("authenticator"))
                if not (has_mtls or has_auth_ext):
                    findings.append(
                        self._make_finding(
                            "OTELPII-002",
                            loc,
                            "Enable mTLS (tls.client_ca_file) or attach an oidc/bearertokenauth extension.",
                        )
                    )

                # OTELPII-003: Wildcard bind without auth guardrail
                endpoint = str(proto_cfg.get("endpoint", ""))
                net_restricted = bool(proto_cfg.get("network_policy_restricted", False))
                if endpoint and _is_wildcard_endpoint(endpoint) and not (
                    has_mtls or has_auth_ext or net_restricted
                ):
                    findings.append(
                        self._make_finding(
                            "OTELPII-003",
                            loc,
                            "Bind OTLP receiver to a private interface or enforce mTLS/auth guardrails.",
                        )
                    )

    def _check_pipelines_and_processors(
        self, cfg: dict[str, Any], findings: list[OtelPiiFinding]
    ) -> None:
        processors_cfg = cfg.get("processors") or {}
        service = cfg.get("service") or {}
        pipelines = service.get("pipelines") or {}

        for pipe_name, pipe_cfg in pipelines.items():
            if not isinstance(pipe_cfg, dict):
                continue
            loc = f"service.pipelines.{pipe_name}"
            proc_list = [str(p) for p in (pipe_cfg.get("processors") or [])]
            base_procs = [p.split("/")[0] for p in proc_list]

            # OTELPII-004: memory_limiter first
            if not base_procs or base_procs[0] != "memory_limiter":
                findings.append(
                    self._make_finding(
                        "OTELPII-004",
                        loc,
                        "Place memory_limiter as the first processor in every telemetry pipeline.",
                    )
                )

            # OTELPII-005: redaction or transform PII scrubber present
            if not any(bp in {"redaction", "transform"} for bp in base_procs):
                findings.append(
                    self._make_finding(
                        "OTELPII-005",
                        loc,
                        "Add a redaction or OTTL transform processor before batch/export stages.",
                    )
                )

            # OTELPII-019: batch processor present and bounded timeout
            batch_refs = [p for p in proc_list if p.split("/")[0] == "batch"]
            if not batch_refs:
                findings.append(
                    self._make_finding(
                        "OTELPII-019",
                        loc,
                        "Include a batch processor with bounded timeout (<= 30s) and send_batch_max_size.",
                    )
                )
            else:
                for b_name in batch_refs:
                    b_cfg = processors_cfg.get(b_name) or {}
                    if isinstance(b_cfg, dict):
                        timeout_s = parse_duration_seconds(b_cfg.get("timeout", "5s"))
                        max_size = b_cfg.get("send_batch_max_size")
                        if (timeout_s is not None and timeout_s > 30.0) or (
                            max_size is not None and (int(max_size) <= 0 or int(max_size) > 32768)
                        ):
                            findings.append(
                                self._make_finding(
                                    "OTELPII-019",
                                    f"processors.{b_name}",
                                    "Keep batch timeout <= 30s and send_batch_max_size bounded (<= 32768).",
                                )
                            )

            # OTELPII-015: debug / logging exporter at detailed verbosity in active pipeline
            exp_list = [str(e) for e in (pipe_cfg.get("exporters") or [])]
            exporters_cfg = cfg.get("exporters") or {}
            for exp_name in exp_list:
                base_exp = exp_name.split("/")[0]
                if base_exp in {"debug", "logging"}:
                    e_cfg = exporters_cfg.get(exp_name) or {}
                    verbosity = str(
                        (e_cfg.get("verbosity") or e_cfg.get("loglevel") or "basic")
                        if isinstance(e_cfg, dict)
                        else "basic"
                    ).lower()
                    if self.production_mode and verbosity in {"detailed", "debug"}:
                        findings.append(
                            self._make_finding(
                                "OTELPII-015",
                                f"{loc}.exporters.{exp_name}",
                                "Disable debug/logging exporter with detailed verbosity in production pipelines.",
                            )
                        )

        # OTELPII-006: redaction processor allow-list strictness
        for proc_name, proc_cfg in processors_cfg.items():
            if str(proc_name).split("/")[0] != "redaction":
                continue
            if not isinstance(proc_cfg, dict):
                proc_cfg = {}
            allow_all = bool(proc_cfg.get("allow_all_keys", False))
            allowed_keys = proc_cfg.get("allowed_keys")
            has_wildcard = isinstance(allowed_keys, list) and any(
                str(k).strip() == "*" for k in allowed_keys
            )
            if allow_all or not isinstance(allowed_keys, list) or len(allowed_keys) == 0 or has_wildcard:
                findings.append(
                    self._make_finding(
                        "OTELPII-006",
                        f"processors.{proc_name}",
                        "Set allow_all_keys: false and define an explicit non-wildcard allowed_keys list.",
                    )
                )

        # OTELPII-018: Config-level high-cardinality metric attributes check
        metric_attrs = (cfg.get("metrics") or {}).get("resource_attributes") or []
        if isinstance(metric_attrs, list):
            for attr in metric_attrs:
                if str(attr).lower() in HIGH_CARDINALITY_METRIC_KEYS:
                    findings.append(
                        self._make_finding(
                            "OTELPII-018",
                            f"metrics.resource_attributes.{attr}",
                            "Drop high-cardinality user/session/request identifiers from metric labels.",
                        )
                    )

    def _check_exporters(
        self, cfg: dict[str, Any], findings: list[OtelPiiFinding]
    ) -> None:
        exporters = cfg.get("exporters") or {}
        for exp_name, exp_cfg in exporters.items():
            base_name = str(exp_name).split("/")[0]
            if not isinstance(exp_cfg, dict):
                exp_cfg = {}

            # OTELPII-015 standalone check for production debug exporter
            if base_name in {"debug", "logging"}:
                verbosity = str(
                    exp_cfg.get("verbosity") or exp_cfg.get("loglevel") or "basic"
                ).lower()
                if self.production_mode and verbosity in {"detailed", "debug"}:
                    findings.append(
                        self._make_finding(
                            "OTELPII-015",
                            f"exporters.{exp_name}",
                            "Remove detailed debug/logging exporter configuration from production.",
                        )
                    )
                continue

            if base_name in LOCAL_EXPORTER_PREFIXES:
                continue

            loc = f"exporters.{exp_name}"
            endpoint = str(exp_cfg.get("endpoint", "")).lower()
            tls_cfg = exp_cfg.get("tls")

            # OTELPII-016: Exporter TLS 1.2+/1.3 and strict cert verification
            insecure_http = endpoint.startswith("http://")
            tls_insecure = not isinstance(tls_cfg, dict) or bool(tls_cfg.get("insecure", False))
            skip_verify = isinstance(tls_cfg, dict) and bool(
                tls_cfg.get("insecure_skip_verify", False)
            )
            min_ver = (
                _parse_tls_min_version(tls_cfg.get("min_version"))
                if isinstance(tls_cfg, dict)
                else None
            )
            weak_min_ver = min_ver is not None and min_ver < 1.2

            if insecure_http or tls_insecure or skip_verify or weak_min_ver:
                findings.append(
                    self._make_finding(
                        "OTELPII-016",
                        loc,
                        "Enforce TLS 1.2+ with insecure: false and insecure_skip_verify: false on exporters.",
                    )
                )

            # OTELPII-017: Bounded sending_queue & retry_on_failure
            sq = exp_cfg.get("sending_queue")
            rf = exp_cfg.get("retry_on_failure")
            sq_ok = (
                isinstance(sq, dict)
                and bool(sq.get("enabled", False))
                and isinstance(sq.get("queue_size"), int)
                and 0 < int(sq["queue_size"]) <= 50000
            )
            max_elapsed = (
                parse_duration_seconds(rf.get("max_elapsed_time"))
                if isinstance(rf, dict)
                else None
            )
            rf_ok = (
                isinstance(rf, dict)
                and bool(rf.get("enabled", False))
                and (max_elapsed is not None and max_elapsed > 0)
            )
            if not (sq_ok and rf_ok):
                findings.append(
                    self._make_finding(
                        "OTELPII-017",
                        loc,
                        "Enable bounded sending_queue (queue_size <= 50000) and retry_on_failure with finite max_elapsed_time.",
                    )
                )

    def _check_extensions(
        self, cfg: dict[str, Any], findings: list[OtelPiiFinding]
    ) -> None:
        extensions = cfg.get("extensions") or {}
        for ext_name, ext_cfg in extensions.items():
            base_ext = str(ext_name).split("/")[0]
            if base_ext not in {"zpages", "pprof", "health_check"}:
                continue
            if not isinstance(ext_cfg, dict):
                ext_cfg = {}
            endpoint = str(ext_cfg.get("endpoint", ""))
            has_auth = bool(ext_cfg.get("auth")) or (
                isinstance(ext_cfg.get("tls"), dict)
                and bool(ext_cfg["tls"].get("client_ca_file"))
            )
            if endpoint and not _is_loopback_endpoint(endpoint) and not has_auth:
                findings.append(
                    self._make_finding(
                        "OTELPII-020",
                        f"extensions.{ext_name}",
                        "Bind diagnostic extensions to 127.0.0.1/localhost or protect them with mTLS/auth.",
                    )
                )

    def _check_telemetry_canaries(
        self,
        cfg: dict[str, Any],
        samples: dict[str, Any],
        findings: list[OtelPiiFinding],
    ) -> None:
        # Config-level SQL literal or GenAI capture flags
        instr = cfg.get("instrumentation") or {}
        if isinstance(instr, dict):
            if bool((instr.get("db") or {}).get("record_sql_literals", False)):
                findings.append(
                    self._make_finding(
                        "OTELPII-013",
                        "instrumentation.db.record_sql_literals",
                        "Disable SQL literal recording and sanitize db.statement with parameterized placeholders.",
                    )
                )
            genai_cfg = instr.get("genai") or {}
            if bool(genai_cfg.get("capture_content", False)) and not bool(
                genai_cfg.get("redact_prompts", False)
            ):
                findings.append(
                    self._make_finding(
                        "OTELPII-014",
                        "instrumentation.genai.capture_content",
                        "Disable raw GenAI prompt/completion capture or enforce OTTL/NER redaction.",
                    )
                )

        # OTELPII-012: W3C Baggage inspection
        baggage = samples.get("baggage")
        if isinstance(baggage, dict):
            for k, v in baggage.items():
                key_l = str(k).lower()
                if any(tok in key_l for tok in SENSITIVE_BAGGAGE_TOKENS) and not _is_redacted_or_pseudonymized(str(v)):
                    findings.append(
                        self._make_finding(
                            "OTELPII-012",
                            f"telemetry.baggage.{k}",
                            "Strip PII/session keys from W3C baggage; propagate only opaque tenant or correlation IDs.",
                        )
                    )
        elif isinstance(baggage, str):
            for pair in baggage.split(","):
                if "=" not in pair:
                    continue
                k, v = pair.split("=", 1)
                key_l = k.strip().lower()
                if any(tok in key_l for tok in SENSITIVE_BAGGAGE_TOKENS) and not _is_redacted_or_pseudonymized(v):
                    findings.append(
                        self._make_finding(
                            "OTELPII-012",
                            f"telemetry.baggage.{k.strip()}",
                            "Strip PII/session keys from W3C baggage header propagation.",
                        )
                    )

        # OTELPII-018: Metric attribute high-cardinality check
        for idx, metric in enumerate(samples.get("metrics") or []):
            if not isinstance(metric, dict):
                continue
            attrs = metric.get("attributes") or metric.get("labels") or {}
            if isinstance(attrs, dict):
                for attr_k in attrs:
                    if str(attr_k).lower() in HIGH_CARDINALITY_METRIC_KEYS:
                        findings.append(
                            self._make_finding(
                                "OTELPII-018",
                                f"telemetry.metrics[{idx}].attributes.{attr_k}",
                                "Remove unbounded high-cardinality keys from metric dimensions.",
                            )
                        )

        # Deep scan of all string leaves across spans, logs, metrics, baggage
        for path, leaf_key, val in _iter_string_leaves(samples):
            if _is_redacted_or_pseudonymized(val):
                continue
            key_l = leaf_key.lower()

            # OTELPII-007: Raw US SSN
            if SSN_PATTERN.search(val):
                findings.append(
                    self._make_finding(
                        "OTELPII-007",
                        path,
                        "Scrub US SSN patterns in OTel Collector redaction/OTTL transform before export.",
                    )
                )

            # OTELPII-008: Valid Luhn-checked payment card PAN
            for cand in PAN_CANDIDATE_PATTERN.findall(val):
                if luhn_checksum_valid(cand):
                    findings.append(
                        self._make_finding(
                            "OTELPII-008",
                            path,
                            "Mask or drop Luhn-valid payment card PANs prior to telemetry emission.",
                        )
                    )
                    break

            # OTELPII-009: Bearer token or JWT
            if (
                JWT_PATTERN.search(val)
                or BEARER_PATTERN.search(val)
                or (
                    key_l
                    in {
                        "http.request.header.authorization",
                        "authorization",
                        "auth.token",
                        "bearer_token",
                    }
                    and len(val.strip()) >= 8
                )
            ):
                findings.append(
                    self._make_finding(
                        "OTELPII-009",
                        path,
                        "Drop http.request.header.authorization and scrub JWT/Bearer tokens in OTTL.",
                    )
                )

            # OTELPII-010: Cloud credentials or PEM private key
            for _, secret_re in CLOUD_SECRET_PATTERNS:
                if secret_re.search(val):
                    findings.append(
                        self._make_finding(
                            "OTELPII-010",
                            path,
                            "Revoke leaked credentials immediately and block cloud secret patterns in Collector.",
                        )
                    )
                    break

            # OTELPII-011: Unmasked email / phone / IP without HMAC-SHA256 pseudonymization
            has_email = bool(EMAIL_PATTERN.search(val))
            has_phone = bool(PHONE_PATTERN.search(val)) and not bool(SSN_PATTERN.search(val))
            has_ip = any(
                _is_valid_non_loopback_ipv4(ip_match)
                for ip_match in IPV4_PATTERN.findall(val)
            )
            if has_email or has_phone or has_ip:
                findings.append(
                    self._make_finding(
                        "OTELPII-011",
                        path,
                        "Replace raw email, phone, and IP attributes with keyed HMAC-SHA256 pseudonyms.",
                    )
                )

            # OTELPII-012: Baggage attribute embedded in span/log headers
            if key_l in {"baggage", "w3c.baggage", "http.request.header.baggage"}:
                for pair in val.split(","):
                    if "=" in pair:
                        bk, bv = pair.split("=", 1)
                        if any(tok in bk.strip().lower() for tok in SENSITIVE_BAGGAGE_TOKENS) and not _is_redacted_or_pseudonymized(bv):
                            findings.append(
                                self._make_finding(
                                    "OTELPII-012",
                                    path,
                                    "Sanitize W3C baggage headers to remove PII and session identifiers.",
                                )
                            )
                            break

            # OTELPII-013: Raw SQL bind parameters in db.statement / db.query.text
            if key_l in {"db.statement", "db.query.text", "sql.query"}:
                if any(pat.search(val) for pat in SQL_LITERAL_PATTERNS):
                    findings.append(
                        self._make_finding(
                            "OTELPII-013",
                            path,
                            "Parameterize db.statement literals (e.g., replace string literals with '?') before export.",
                        )
                    )

            # OTELPII-014: Unredacted GenAI prompts/completions
            if key_l in GENAI_CONTENT_KEYS and len(val.strip()) > 0:
                findings.append(
                    self._make_finding(
                        "OTELPII-014",
                        path,
                        "Redact gen_ai.prompt/completion payloads or store only hashed/redacted metadata.",
                    )
                )


def build_secure_baseline_config() -> dict[str, Any]:
    """Return a compliant reference OpenTelemetry Collector configuration."""
    return {
        "extensions": {
            "oidc": {"issuer_url": "https://idp.internal.example"},
            "health_check": {"endpoint": "127.0.0.1:13133"},
        },
        "receivers": {
            "otlp": {
                "protocols": {
                    "grpc": {
                        "endpoint": "10.20.0.10:4317",
                        "tls": {
                            "insecure": False,
                            "cert_file": "/etc/otel/certs/server.crt",
                            "key_file": "/etc/otel/certs/server.key",
                            "client_ca_file": "/etc/otel/certs/ca.crt",
                        },
                        "auth": {"authenticator": "oidc"},
                    },
                    "http": {
                        "endpoint": "10.20.0.10:4318",
                        "tls": {
                            "insecure": False,
                            "cert_file": "/etc/otel/certs/server.crt",
                            "key_file": "/etc/otel/certs/server.key",
                            "client_ca_file": "/etc/otel/certs/ca.crt",
                        },
                        "auth": {"authenticator": "oidc"},
                    },
                }
            }
        },
        "processors": {
            "memory_limiter": {
                "check_interval": "1s",
                "limit_mib": 1536,
                "spike_limit_mib": 384,
            },
            "redaction": {
                "allow_all_keys": False,
                "allowed_keys": [
                    "service.name",
                    "http.request.method",
                    "http.response.status_code",
                    "db.system",
                    "db.statement",
                ],
                "blocked_values": [r"\b\d{3}-\d{2}-\d{4}\b"],
            },
            "transform/pii": {
                "error_mode": "ignore",
                "log_statements": [],
            },
            "batch": {
                "timeout": "5s",
                "send_batch_size": 1024,
                "send_batch_max_size": 2048,
            },
        },
        "exporters": {
            "otlp/siem": {
                "endpoint": "https://siem-ingest.internal.example:4317",
                "tls": {
                    "insecure": False,
                    "insecure_skip_verify": False,
                    "min_version": "1.3",
                },
                "sending_queue": {
                    "enabled": True,
                    "num_consumers": 10,
                    "queue_size": 5000,
                },
                "retry_on_failure": {
                    "enabled": True,
                    "initial_interval": "5s",
                    "max_interval": "30s",
                    "max_elapsed_time": "300s",
                },
            }
        },
        "service": {
            "extensions": ["oidc", "health_check"],
            "pipelines": {
                "traces": {
                    "receivers": ["otlp"],
                    "processors": ["memory_limiter", "redaction", "transform/pii", "batch"],
                    "exporters": ["otlp/siem"],
                },
                "logs": {
                    "receivers": ["otlp"],
                    "processors": ["memory_limiter", "redaction", "transform/pii", "batch"],
                    "exporters": ["otlp/siem"],
                },
                "metrics": {
                    "receivers": ["otlp"],
                    "processors": ["memory_limiter", "transform/pii", "batch"],
                    "exporters": ["otlp/siem"],
                },
            },
        },
    }


def build_clean_telemetry_samples() -> dict[str, Any]:
    """Return clean telemetry samples free of PII, secrets, or cardinality leaks."""
    pseudo = pseudonymize_hmac_sha256("alice@example.com", "demo-key")
    return {
        "spans": [
            {
                "name": "POST /v1/checkout",
                "attributes": {
                    "service.name": "checkout-api",
                    "http.request.method": "POST",
                    "http.response.status_code": 200,
                    "user.email_hash": pseudo,
                    "db.statement": "SELECT id, status FROM orders WHERE account_id = $1",
                    "gen_ai.prompt": "[REDACTED]",
                },
            }
        ],
        "logs": [
            {
                "severity_text": "INFO",
                "body": "Order processed cleanly",
                "attributes": {
                    "http.request.header.authorization": "[REDACTED]",
                    "tenant.tier": "enterprise",
                },
            }
        ],
        "metrics": [
            {
                "name": "http.server.request.duration",
                "attributes": {
                    "service.name": "checkout-api",
                    "http.route": "/v1/checkout",
                    "http.response.status_code": "200",
                },
            }
        ],
        "baggage": {
            "tenant.tier": "enterprise",
            "region": "us-east-1",
        },
    }
