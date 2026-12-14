#!/usr/bin/env python3
"""
Book287 Companion Lab -- Module 1: Edge Serverless (Cloudflare Workers, D1 & WAF) Static Auditor.
18 deterministic audit rules (EDG001-EDG018), JSON readiness scorecards, and OASIS SARIF 2.1.0 export.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any

TOOL_NAME = "laabe-edge-serverless-waf-auditor"
TOOL_VERSION = "2.17.0"

RULE_CATALOG: dict[str, dict[str, str]] = {
    "EDG001": {
        "title": "Hardcoded Secret or API Token in wrangler.toml [vars] or Worker Source",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "remediation": "Store secrets via `wrangler secret put` or encrypted secret bindings; never commit API tokens, signing keys, or database credentials in `[vars]`.",
    },
    "EDG002": {
        "title": "Missing or Outdated Workers compatibility_date (< 2025-01-01)",
        "severity": "HIGH",
        "cwe": "CWE-1104",
        "remediation": "Pin `compatibility_date` to a modern runtime baseline (>= 2025-01-01) so security patches and Web Standards APIs stay deterministic.",
    },
    "EDG003": {
        "title": "Unparameterized D1 SQL String Interpolation (SQL Injection Risk)",
        "severity": "CRITICAL",
        "cwe": "CWE-89",
        "remediation": "Always use parameterized D1 `.prepare('SELECT ... WHERE id = ?').bind(val)` statements; never interpolate request input into SQL strings.",
    },
    "EDG004": {
        "title": "Missing Worker CPU Time / Request Body Limits (Economic-DoS Exposure)",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "remediation": "Configure explicit `limits.cpu_ms` (<= 50ms for edge APIs) and enforce strict `max_body_bytes` caps before parsing payloads.",
    },
    "EDG005": {
        "title": "Missing Edge-to-Origin HMAC Signature or mTLS Verification",
        "severity": "HIGH",
        "cwe": "CWE-345",
        "remediation": "Authenticate Worker-to-origin and webhook traffic with constant-time HMAC-SHA256 signatures or mTLS client certificates to prevent origin bypass.",
    },
    "EDG006": {
        "title": "Insecure Wildcard CORS Combined With Access-Control-Allow-Credentials",
        "severity": "CRITICAL",
        "cwe": "CWE-942",
        "remediation": "Replace `Access-Control-Allow-Origin: *` with an explicit origin allowlist whenever `Access-Control-Allow-Credentials: true` is enabled.",
    },
    "EDG007": {
        "title": "Missing Edge Rate-Limiting Binding or WAF Burst Threshold",
        "severity": "HIGH",
        "cwe": "CWE-770",
        "remediation": "Attach deterministic per-IP and per-tenant token-bucket rate limits at the edge before invoking D1 queries or upstream origins.",
    },
    "EDG008": {
        "title": "Plaintext HTTP Upstream Fetch or Missing HSTS Enforcement",
        "severity": "HIGH",
        "cwe": "CWE-319",
        "remediation": "Enforce HTTPS/TLS 1.3 for all upstream `fetch()` targets and emit `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
    },
    "EDG009": {
        "title": "Missing Core Edge Security Headers (CSP / nosniff / X-Frame-Options)",
        "severity": "MEDIUM",
        "cwe": "CWE-693",
        "remediation": "Inject `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY` inside the Worker response middleware.",
    },
    "EDG010": {
        "title": "Public Edge Caching Enabled on Authenticated or Private API Routes",
        "severity": "HIGH",
        "cwe": "CWE-200",
        "remediation": "Emit `Cache-Control: private, no-store` whenever `Authorization` or `Cookie` headers are present so tenant responses are never shared at the PoP.",
    },
    "EDG011": {
        "title": "Non-Idempotent D1 Write Mutation Without Batch Transaction or Conflict Guard",
        "severity": "HIGH",
        "cwe": "CWE-662",
        "remediation": "Wrap multi-statement D1 writes in `db.batch([...])` and guard mutations with unique idempotency keys (`ON CONFLICT DO NOTHING`).",
    },
    "EDG012": {
        "title": "Missing D1 Causal Session Bookmark (Read-Your-Own-Writes Violation)",
        "severity": "MEDIUM",
        "cwe": "CWE-755",
        "remediation": "Propagate D1 session bookmarks (`withSession(bookmark)`) across requests so post-write reads never serve stale regional replicas.",
    },
    "EDG013": {
        "title": "Unvalidated Outbound Edge fetch() URL (SSRF / Cloud IMDS Risk)",
        "severity": "CRITICAL",
        "cwe": "CWE-918",
        "remediation": "Validate all dynamic outbound URLs against an explicit host allowlist and block RFC 1918, loopback, IPv6 ULA, and `169.254.169.254` IMDS targets.",
    },
    "EDG014": {
        "title": "Missing Bot-Score / Turnstile / JWT Gate on Public Mutation Endpoints",
        "severity": "HIGH",
        "cwe": "CWE-284",
        "remediation": "Require verified JWT claims or edge bot-score/Turnstile challenge verification on every unauthenticated `POST`/`PUT`/`DELETE` route.",
    },
    "EDG015": {
        "title": "Missing Queue Dead-Letter Queue (DLQ) or Bounded max_retries",
        "severity": "MEDIUM",
        "cwe": "CWE-755",
        "remediation": "Configure `dead_letter_queue` and bounded `max_retries` (1-5) on every Cloudflare Queue consumer to prevent poison-pill infinite loops.",
    },
    "EDG016": {
        "title": "Unbounded D1 SELECT * Query Without LIMIT (Row-Read Billing Explosion)",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "remediation": "Select explicit columns, use indexed predicates, and enforce bounded `LIMIT` pagination on every D1 query to prevent runaway row-read charges.",
    },
    "EDG017": {
        "title": "Missing Structured JSON Edge Telemetry / PII Redaction in Logs",
        "severity": "MEDIUM",
        "cwe": "CWE-778",
        "remediation": "Emit single-line JSON logs with `cf_ray`, `traceparent`, latency metrics, and automated PII/token redaction before forwarding to Logpush.",
    },
    "EDG018": {
        "title": "Exposed Production *.workers.dev Route Bypassing Custom-Domain WAF",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "remediation": "Set `workers_dev = false` in production `wrangler.toml` so all traffic must traverse your custom-domain Zero-Latency WAF and Access policies.",
    },
}

SEVERITY_PENALTY: dict[str, int] = {
    "CRITICAL": 18,
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 2,
}

SARIF_LEVEL: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    title: str
    cwe: str
    source: str
    line: int
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _find_line(text: str, pattern: str) -> int:
    for idx, ln in enumerate(text.splitlines(), 1):
        if re.search(pattern, ln, re.I):
            return idx
    return 1


def _add(findings: list[AuditFinding], rule_id: str, source: str, line: int, evidence: str) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            cwe=meta["cwe"],
            source=source,
            line=max(1, line),
            evidence=evidence.strip()[:220],
            remediation=meta["remediation"],
        )
    )


def audit_edge_config(config_text: str, source_name: str = "wrangler.toml") -> list[AuditFinding]:
    """Deterministically audit a Cloudflare Workers / D1 / WAF config or source snapshot across EDG001-EDG018."""
    findings: list[AuditFinding] = []
    text = config_text or ""
    low = text.lower()

    # EDG001: Hardcoded secrets in [vars] or code
    sec_pat = (
        r"""(?:sk_live_[A-Za-z0-9]{12,}|cf_api_token\s*[:=]\s*["'][^"']{12,}["']|"""
        r"""origin_hmac_secret\s*[:=]\s*["'](?![\s$<{])[A-Za-z0-9_\-]{12,}["']|"""
        r"""jwt_secret\s*[:=]\s*["'](?![\s$<{])[A-Za-z0-9_\-]{12,}["']|"""
        r"""d1_auth_token\s*[:=]\s*["'](?![\s$<{])[A-Za-z0-9_\-]{12,}["'])"""
    )
    m_sec = re.search(sec_pat, text, re.I)
    if m_sec:
        _add(findings, "EDG001", source_name, _find_line(text, sec_pat), f"Hardcoded secret literal detected: {m_sec.group(0)[:48]}")

    # EDG002: Missing or outdated compatibility_date
    m_date = re.search(r"""compatibility_date\s*[:=]\s*["']?(\d{4}-\d{2}-\d{2})["']?""", text, re.I)
    if not m_date:
        _add(findings, "EDG002", source_name, 1, "Missing compatibility_date baseline")
    elif m_date.group(1) < "2025-01-01":
        _add(findings, "EDG002", source_name, _find_line(text, r"compatibility_date"), f"Outdated compatibility_date={m_date.group(1)} (< 2025-01-01)")

    # EDG003: Unparameterized D1 SQL interpolation
    sqli_pat = r"""(?:prepare\s*\(\s*`[^`]*\$\{|prepare\s*\(\s*f["'][^"']*\{|prepare\s*\([^)]*\+|d1_parameterized_queries\s*[:=]\s*false)"""
    m_sqli = re.search(sqli_pat, text, re.I)
    if m_sqli:
        _add(findings, "EDG003", source_name, _find_line(text, sqli_pat), f"Unparameterized D1 SQL detected: {m_sqli.group(0)[:64]}")

    # EDG004: Missing CPU time / body limits
    m_cpu = re.search(r"""cpu_ms\s*[:=]\s*(\d+)""", text, re.I)
    m_body = re.search(r"""max_body_bytes\s*[:=]\s*(\d+)""", text, re.I)
    if not m_cpu or int(m_cpu.group(1)) <= 0 or int(m_cpu.group(1)) > 50 or not m_body or int(m_body.group(1)) <= 0:
        _add(findings, "EDG004", source_name, _find_line(text, r"cpu_ms|max_body_bytes"), "Missing or excessive cpu_ms (>50) or missing max_body_bytes limit")

    # EDG005: Missing origin HMAC or mTLS authentication
    if not re.search(r"""(origin_hmac_verify\s*[:=]\s*true|origin_mtls\s*[:=]\s*true)""", low):
        _add(findings, "EDG005", source_name, _find_line(text, r"origin_hmac|origin_mtls"), "Neither origin_hmac_verify=true nor origin_mtls=true configured")

    # EDG006: Wildcard CORS with credentials
    has_star_cors = bool(re.search(r"""access_control_allow_origin\s*[:=]\s*["']?\*["']?""", low))
    has_creds = bool(re.search(r"""access_control_allow_credentials\s*[:=]\s*true""", low))
    if has_star_cors and has_creds:
        _add(findings, "EDG006", source_name, _find_line(text, r"access_control_allow_origin"), "Wildcard CORS '*' combined with Access-Control-Allow-Credentials=true")

    # EDG007: Missing edge rate-limiting binding
    if not re.search(r"""(rate_limit_binding\s*[:=]\s*true|waf_rate_limit_rpm\s*[:=]\s*[1-9]\d*)""", low):
        _add(findings, "EDG007", source_name, _find_line(text, r"rate_limit"), "Edge rate limiting binding / waf_rate_limit_rpm missing or disabled")

    # EDG008: Plaintext HTTP upstream or missing HSTS
    if re.search(r"""http://(?!localhost|127\.0\.0\.1)""", low) or not re.search(r"""hsts_enabled\s*[:=]\s*true""", low):
        _add(findings, "EDG008", source_name, _find_line(text, r"http://|hsts"), "Plaintext http:// upstream detected or hsts_enabled != true")

    # EDG009: Missing edge security headers
    if not (
        re.search(r"""content_security_policy\s*[:=]\s*["']?[^"'\n]+""", low)
        and re.search(r"""x_content_type_options\s*[:=]\s*["']?nosniff["']?""", low)
        and re.search(r"""x_frame_options\s*[:=]\s*["']?(deny|sameorigin)["']?""", low)
    ):
        _add(findings, "EDG009", source_name, _find_line(text, r"content_security_policy|x_frame"), "Missing required CSP, X-Content-Type-Options=nosniff, or X-Frame-Options")

    # EDG010: Public edge cache on private/auth routes
    if re.search(r"""auth_route_cache_control\s*[:=]\s*["']?public""", low) or not re.search(r"""auth_route_cache_control\s*[:=]\s*["']?private,\s*no-store["']?""", low):
        _add(findings, "EDG010", source_name, _find_line(text, r"auth_route_cache_control"), "Auth routes must enforce Cache-Control: private, no-store")

    # EDG011: Non-idempotent D1 write without batch/idempotency lock
    if not re.search(r"""d1_idempotent_batch_writes\s*[:=]\s*true""", low):
        _add(findings, "EDG011", source_name, _find_line(text, r"d1_idempotent"), "d1_idempotent_batch_writes is not enabled")

    # EDG012: Missing D1 session bookmark RYOW
    if not re.search(r"""d1_session_bookmarks\s*[:=]\s*true""", low):
        _add(findings, "EDG012", source_name, _find_line(text, r"d1_session_bookmarks"), "d1_session_bookmarks (RYOW causal consistency) is not enabled")

    # EDG013: Unvalidated outbound fetch SSRF risk
    if re.search(r"""allow_private_egress\s*[:=]\s*true""", low) or not re.search(r"""ssrf_egress_allowlist\s*[:=]\s*true""", low):
        _add(findings, "EDG013", source_name, _find_line(text, r"ssrf|egress"), "ssrf_egress_allowlist != true or allow_private_egress=true")

    # EDG014: Missing bot/Turnstile/JWT gate on public mutations
    if not re.search(r"""mutation_auth_or_turnstile\s*[:=]\s*true""", low):
        _add(findings, "EDG014", source_name, _find_line(text, r"mutation_auth|turnstile"), "Public mutation routes lack JWT/Turnstile/bot-score verification")

    # EDG015: Missing queue DLQ or bounded max_retries
    m_retries = re.search(r"""queue_max_retries\s*[:=]\s*(\d+)""", low)
    has_dlq = bool(re.search(r"""dead_letter_queue\s*[:=]\s*["']?[a-z0-9_\-]{3,}["']?""", low))
    if not has_dlq or not m_retries or not (1 <= int(m_retries.group(1)) <= 5):
        _add(findings, "EDG015", source_name, _find_line(text, r"dead_letter_queue|queue_max_retries"), "Missing dead_letter_queue or queue_max_retries outside [1, 5]")

    # EDG016: Unbounded D1 SELECT * without LIMIT
    if re.search(r"""select\s+\*\s+from\s+[a-z0-9_]+(?![^\n;]*\blimit\b)""", low) or re.search(r"""d1_enforce_query_limit\s*[:=]\s*false""", low) or not re.search(r"""d1_enforce_query_limit\s*[:=]\s*true""", low):
        _add(findings, "EDG016", source_name, _find_line(text, r"select\s+\*|d1_enforce_query_limit"), "Unbounded SELECT * without LIMIT or d1_enforce_query_limit != true")

    # EDG017: Missing structured JSON telemetry / PII redaction
    if not (re.search(r"""structured_json_logs\s*[:=]\s*true""", low) and re.search(r"""log_pii_redaction\s*[:=]\s*true""", low)):
        _add(findings, "EDG017", source_name, _find_line(text, r"structured_json_logs|log_pii"), "structured_json_logs=true and log_pii_redaction=true are both required")

    # EDG018: Exposed workers.dev production route
    if re.search(r"""workers_dev\s*[:=]\s*true""", low) or not re.search(r"""workers_dev\s*[:=]\s*false""", low):
        _add(findings, "EDG018", source_name, _find_line(text, r"workers_dev"), "workers_dev must be explicitly set to false in production")

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    rule_counts: dict[str, int] = {}
    penalty = 0
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        rule_counts[f.rule_id] = rule_counts.get(f.rule_id, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 5)
    score = max(0, 100 - penalty)
    if score >= 95 and by_sev["CRITICAL"] == 0 and by_sev["HIGH"] == 0:
        grade = "A"
    elif score >= 85 and by_sev["CRITICAL"] == 0:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    release_blocked = by_sev["CRITICAL"] > 0 or by_sev["HIGH"] > 0
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "by_severity": by_sev,
        "rule_counts": rule_counts,
        "release_blocked": release_blocked,
    }


def export_sarif_210(findings: list[AuditFinding], source_name: str = "wrangler.toml") -> dict[str, Any]:
    """Export findings as a valid OASIS SARIF 2.1.0 log object."""
    rules_sarif = []
    for rid in sorted(RULE_CATALOG.keys()):
        meta = RULE_CATALOG[rid]
        rules_sarif.append(
            {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["remediation"]},
                "properties": {"security-severity": "9.0" if meta["severity"] == "CRITICAL" else ("7.5" if meta["severity"] == "HIGH" else "5.0"), "tags": ["edge-serverless", "cloudflare-workers", "d1", "waf", meta["cwe"]]},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.title} -- {f.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.source or source_name},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "properties": {"severity": f.severity, "cwe": f.cwe, "remediation": f.remediation},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_sarif,
                    }
                },
                "results": results,
            }
        ],
    }


def hardened_reference_config() -> str:
    """Return a clean production wrangler.toml reference baseline passing all 18 rules."""
    return "\n".join(
        [
            'name = "edge-zero-latency-api"',
            'compatibility_date = "2026-12-01"',
            "workers_dev = false",
            "cpu_ms = 25",
            "max_body_bytes = 262144",
            "d1_parameterized_queries = true",
            "d1_idempotent_batch_writes = true",
            "d1_session_bookmarks = true",
            "d1_enforce_query_limit = true",
            "origin_hmac_verify = true",
            "origin_mtls = true",
            'access_control_allow_origin = "https://app.example.com"',
            "access_control_allow_credentials = true",
            "rate_limit_binding = true",
            "waf_rate_limit_rpm = 600",
            'upstream_url = "https://origin.example.com/v1"',
            "hsts_enabled = true",
            'content_security_policy = "default-src \'none\'; frame-ancestors \'none\'"',
            'x_content_type_options = "nosniff"',
            'x_frame_options = "DENY"',
            'auth_route_cache_control = "private, no-store"',
            "ssrf_egress_allowlist = true",
            "allow_private_egress = false",
            "mutation_auth_or_turnstile = true",
            'dead_letter_queue = "edge-events-dlq"',
            "queue_max_retries = 3",
            "structured_json_logs = true",
            "log_pii_redaction = true",
        ]
    )


if __name__ == "__main__":
    ref = hardened_reference_config()
    fnd = audit_edge_config(ref, "wrangler.toml")
    print(json.dumps({"scorecard": compute_readiness_score(fnd), "sarif_version": export_sarif_210(fnd)["version"]}, indent=2))
