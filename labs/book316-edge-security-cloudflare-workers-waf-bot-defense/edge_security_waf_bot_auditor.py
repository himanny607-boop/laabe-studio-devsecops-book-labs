#!/usr/bin/env python3
"""
Book 316 (Lab #111) -- Edge Security Engineering: Cloudflare Workers, WAF & Bot Defense Static Auditor.
18 deterministic rules (EWF001-EWF018) with native OASIS SARIF 2.1.0 output and readiness scoring.
Zero third-party dependencies (Python 3.11+ stdlib only). Companion to LS-202 ($24).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

TOOL_NAME = "laabe-edge-security-workers-waf-auditor"
TOOL_VERSION = "2027.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_PENALTY = {"CRITICAL": 18, "HIGH": 11, "MEDIUM": 6, "LOW": 2}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


@dataclass(frozen=True)
class AuditRule:
    rule_id: str
    title: str
    severity: str
    cwe: str
    standard_ref: str
    remediation: str


RULES: dict[str, AuditRule] = {
    "EWF001": AuditRule(
        "EWF001",
        "Edge TLS must enforce full_strict mode, TLS 1.3 minimum, and HSTS preload",
        "CRITICAL",
        "CWE-319",
        "OWASP Edge TLS / PCI-DSS 4.2",
        "Set ssl_mode = full_strict, min_tls_version = 1.3, and hsts_preload = true.",
    ),
    "EWF002": AuditRule(
        "EWF002",
        "Origin must be locked down via Authenticated Origin Pulls (mTLS) or Tunnel with zero direct public access",
        "CRITICAL",
        "CWE-284",
        "Origin Shield / Zero-Trust Edge",
        "Enable authenticated_origin_pulls_mtls = true and origin_direct_public_access = false.",
    ),
    "EWF003": AuditRule(
        "EWF003",
        "Zero hardcoded API tokens, Turnstile secrets, or HMAC keys in wrangler/edge configs",
        "CRITICAL",
        "CWE-798",
        "OWASP Secrets Management",
        "Store secrets via Workers Secrets / vault:// / env:// indirection; never commit literal tokens.",
    ),
    "EWF004": AuditRule(
        "EWF004",
        "OWASP CRS and Managed WAF rules must run in block mode with anomaly threshold <= 40",
        "CRITICAL",
        "CWE-693",
        "OWASP CRS / WAF Enforcement",
        "Set waf_managed_mode = block and waf_anomaly_threshold between 10 and 40.",
    ),
    "EWF005": AuditRule(
        "EWF005",
        "Edge rate limiting must protect auth and API routes with composite IP/JA4 keys",
        "HIGH",
        "CWE-770",
        "OWASP API4 Unrestricted Resource Consumption",
        "Enable edge_rate_limit_enabled = true, auth_rpm_limit <= 60, and composite_rate_key = true.",
    ),
    "EWF006": AuditRule(
        "EWF006",
        "Bot Management / JA4 scoring must block or challenge automated low-score traffic",
        "HIGH",
        "CWE-799",
        "OWASP Automated Threats (OAT)",
        "Enable bot_management_enabled = true, ja4_fingerprinting = true, bot_block_score >= 10, bot_challenge_score >= 30.",
    ),
    "EWF007": AuditRule(
        "EWF007",
        "Server-side Turnstile verification must guard login, signup, and checkout endpoints",
        "HIGH",
        "CWE-307",
        "Credential Stuffing & Carding Defense",
        "Set turnstile_server_verify = true and turnstile_replay_protection = true.",
    ),
    "EWF008": AuditRule(
        "EWF008",
        "Worker outbound fetch() must block IMDS (169.254.169.254), RFC 1918, and enforce host allowlist",
        "CRITICAL",
        "CWE-918",
        "OWASP SSRF Prevention",
        "Set block_imds_169_254 = true, block_rfc1918_egress = true, and fetch_host_allowlist = true.",
    ),
    "EWF009": AuditRule(
        "EWF009",
        "Strict security headers (CSP without unsafe-eval, nosniff, X-Frame-Options DENY) must be injected at edge",
        "MEDIUM",
        "CWE-693",
        "OWASP Secure Headers",
        "Set strict_csp_enabled = true, csp_allow_unsafe_eval = false, nosniff_header = true, x_frame_options = DENY.",
    ),
    "EWF010": AuditRule(
        "EWF010",
        "Request body size (<= 1 MiB) and JSON nesting depth (<= 32) limits must be enforced at edge",
        "HIGH",
        "CWE-400",
        "Payload & Parser DoS Defense",
        "Set max_request_body_bytes <= 1048576 and max_json_depth <= 32.",
    ),
    "EWF011": AuditRule(
        "EWF011",
        "Worker CPU wall-time (<= 50ms) and subrequest caps (<= 50) must bound algorithmic DoS and cost spikes",
        "MEDIUM",
        "CWE-400",
        "Cloudflare Workers FinOps & DoS",
        "Set worker_cpu_ms_limit <= 50 and max_subrequests <= 50.",
    ),
    "EWF012": AuditRule(
        "EWF012",
        "Cache deception and cache poisoning defenses must normalize paths, strip unkeyed headers, and bypass on auth",
        "HIGH",
        "CWE-444",
        "Web Cache Poisoning / Deception",
        "Set strip_unkeyed_headers = true, bypass_cache_on_auth = true, and normalize_url_paths = true.",
    ),
    "EWF013": AuditRule(
        "EWF013",
        "Edge-to-origin HMAC-SHA256 signing must enforce <= 300s replay window and constant-time comparison",
        "HIGH",
        "CWE-345",
        "Origin Request Integrity",
        "Set origin_hmac_signing = true, hmac_replay_window_seconds <= 300, and constant_time_hmac = true.",
    ),
    "EWF014": AuditRule(
        "EWF014",
        "API schema enforcement and GraphQL depth limits (<= 8) must execute at the edge",
        "HIGH",
        "CWE-20",
        "OWASP API Security / GraphQL Defense",
        "Set openapi_schema_enforce = true and graphql_max_depth between 1 and 8.",
    ),
    "EWF015": AuditRule(
        "EWF015",
        "Leaked credential check and credential-stuffing velocity blocking must be enabled",
        "HIGH",
        "CWE-307",
        "OWASP OAT-008 Credential Stuffing",
        "Set leaked_credential_check = true and credential_velocity_block = true.",
    ),
    "EWF016": AuditRule(
        "EWF016",
        "Edge Logpush telemetry must scrub Authorization, Cookie, PAN, SSN, and email PII before SIEM export",
        "HIGH",
        "CWE-532",
        "GDPR / PCI-DSS Log Hygiene",
        "Set edge_log_pii_scrubbing = true and redact_auth_cookie_headers = true.",
    ),
    "EWF017": AuditRule(
        "EWF017",
        "Workers compatibility_date must be pinned and dynamic eval/Function forbidden",
        "MEDIUM",
        "CWE-95",
        "V8 Isolate Hardening",
        "Pin compatibility_date (YYYY-MM-DD >= 2026-01-01) and set forbid_dynamic_eval = true.",
    ),
    "EWF018": AuditRule(
        "EWF018",
        "Fail-closed WAF policy and tamper-evident HMAC-SHA256 edge security ledger must be active",
        "HIGH",
        "CWE-778",
        "Fail-Closed Edge Governance",
        "Set fail_closed_waf = true and require_hmac_edge_ledger = true.",
    ),
}


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    cwe: str
    standard_ref: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _strip_comment(line: str) -> str:
    in_s = False
    in_d = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d:
            return line[:idx]
    return line


def parse_edge_config(text: str) -> tuple[dict[str, str], dict[str, int]]:
    values: dict[str, str] = {}
    line_map: dict[str, int] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        clean = _strip_comment(raw).strip()
        if not clean or clean.startswith("["):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*[:=]\s*(.+)$", clean)
        if not m:
            continue
        key = m.group(1).strip().lower()
        val = m.group(2).strip()
        if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
            val = val[1:-1]
        values[key] = val.strip()
        line_map[key] = lineno
    return values, line_map


def _is_true(val: str | None) -> bool:
    return (val or "").strip().lower() in ("true", "on", "yes", "1")


def _parse_int(val: str | None, default: int = -1) -> int:
    if val is None:
        return default
    m = re.search(r"-?\d+", val)
    return int(m.group(0)) if m else default


def _add(findings: list[AuditFinding], rule_id: str, message: str, file_path: str, line: int) -> None:
    r = RULES[rule_id]
    findings.append(
        AuditFinding(
            rule_id=r.rule_id,
            severity=r.severity,
            title=r.title,
            message=message,
            file_path=file_path,
            line=max(1, line),
            cwe=r.cwe,
            standard_ref=r.standard_ref,
            remediation=r.remediation,
        )
    )


SECRET_PATTERNS = [
    re.compile(r"0x4AAAAAAA[A-Za-z0-9_-]{12,}"),
    re.compile(r"(?i)(cf_api_token|turnstile_secret|origin_hmac_secret|api_key)\s*[:=]\s*['\"]?(?!vault://|kms://|env://|worker-secret://)([A-Za-z0-9_=-]{10,})"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{20,}"),
]


def audit_edge_security_config(config_text: str, file_path: str = "wrangler_edge_sec.toml") -> list[AuditFinding]:
    cfg, lines = parse_edge_config(config_text)
    findings: list[AuditFinding] = []

    def ln(key: str) -> int:
        return lines.get(key, 1)

    # EWF001
    if not (cfg.get("ssl_mode", "").lower() == "full_strict" and cfg.get("min_tls_version", "") == "1.3" and _is_true(cfg.get("hsts_preload"))):
        _add(findings, "EWF001", f"Weak edge TLS posture: ssl_mode={cfg.get('ssl_mode')}, min_tls={cfg.get('min_tls_version')}, hsts_preload={cfg.get('hsts_preload')}.", file_path, ln("ssl_mode"))

    # EWF002
    if not (_is_true(cfg.get("authenticated_origin_pulls_mtls")) and not _is_true(cfg.get("origin_direct_public_access"))):
        _add(findings, "EWF002", "Origin shield incomplete: require authenticated_origin_pulls_mtls=true and origin_direct_public_access=false.", file_path, ln("authenticated_origin_pulls_mtls"))

    # EWF003
    for lineno, raw in enumerate(config_text.splitlines(), 1):
        clean = _strip_comment(raw)
        if any(p.search(clean) for p in SECRET_PATTERNS):
            _add(findings, "EWF003", "Hardcoded edge secret, API token, or Turnstile key detected.", file_path, lineno)
            break

    # EWF004
    thresh = _parse_int(cfg.get("waf_anomaly_threshold"), 999)
    if not (cfg.get("waf_managed_mode", "").lower() == "block" and 10 <= thresh <= 40):
        _add(findings, "EWF004", f"WAF enforcement weak: mode={cfg.get('waf_managed_mode')}, anomaly_threshold={thresh}.", file_path, ln("waf_managed_mode"))

    # EWF005
    auth_rpm = _parse_int(cfg.get("auth_rpm_limit"), 9999)
    if not (_is_true(cfg.get("edge_rate_limit_enabled")) and 1 <= auth_rpm <= 60 and _is_true(cfg.get("composite_rate_key"))):
        _add(findings, "EWF005", f"Edge rate limiting weak: enabled={cfg.get('edge_rate_limit_enabled')}, auth_rpm_limit={auth_rpm}.", file_path, ln("edge_rate_limit_enabled"))

    # EWF006
    b_block = _parse_int(cfg.get("bot_block_score"), 0)
    b_chal = _parse_int(cfg.get("bot_challenge_score"), 0)
    if not (_is_true(cfg.get("bot_management_enabled")) and _is_true(cfg.get("ja4_fingerprinting")) and b_block >= 10 and b_chal >= 30 and b_block < b_chal):
        _add(findings, "EWF006", f"Bot management/JA4 policy weak: block={b_block}, challenge={b_chal}.", file_path, ln("bot_management_enabled"))

    # EWF007
    if not (_is_true(cfg.get("turnstile_server_verify")) and _is_true(cfg.get("turnstile_replay_protection"))):
        _add(findings, "EWF007", "Turnstile server-side verification and replay protection must be enabled.", file_path, ln("turnstile_server_verify"))

    # EWF008
    if not (_is_true(cfg.get("block_imds_169_254")) and _is_true(cfg.get("block_rfc1918_egress")) and _is_true(cfg.get("fetch_host_allowlist"))):
        _add(findings, "EWF008", "Worker outbound SSRF protections (IMDS/RFC1918/allowlist) incomplete.", file_path, ln("block_imds_169_254"))

    # EWF009
    if not (
        _is_true(cfg.get("strict_csp_enabled"))
        and not _is_true(cfg.get("csp_allow_unsafe_eval"))
        and _is_true(cfg.get("nosniff_header"))
        and cfg.get("x_frame_options", "").upper() == "DENY"
    ):
        _add(findings, "EWF009", "Edge security headers incomplete (CSP/no-unsafe-eval/nosniff/X-Frame-Options DENY).", file_path, ln("strict_csp_enabled"))

    # EWF010
    max_body = _parse_int(cfg.get("max_request_body_bytes"), -1)
    max_depth = _parse_int(cfg.get("max_json_depth"), -1)
    if not (1024 <= max_body <= 1048576 and 1 <= max_depth <= 32):
        _add(findings, "EWF010", f"Payload limits unsafe: max_request_body_bytes={max_body}, max_json_depth={max_depth}.", file_path, ln("max_request_body_bytes"))

    # EWF011
    cpu_ms = _parse_int(cfg.get("worker_cpu_ms_limit"), 999)
    max_sub = _parse_int(cfg.get("max_subrequests"), 999)
    if not (1 <= cpu_ms <= 50 and 1 <= max_sub <= 50):
        _add(findings, "EWF011", f"Worker DoS/FinOps limits unsafe: cpu_ms={cpu_ms}, max_subrequests={max_sub}.", file_path, ln("worker_cpu_ms_limit"))

    # EWF012
    if not (_is_true(cfg.get("strip_unkeyed_headers")) and _is_true(cfg.get("bypass_cache_on_auth")) and _is_true(cfg.get("normalize_url_paths"))):
        _add(findings, "EWF012", "Cache poisoning/deception protections incomplete.", file_path, ln("strip_unkeyed_headers"))

    # EWF013
    win = _parse_int(cfg.get("hmac_replay_window_seconds"), 999)
    if not (_is_true(cfg.get("origin_hmac_signing")) and 1 <= win <= 300 and _is_true(cfg.get("constant_time_hmac"))):
        _add(findings, "EWF013", f"Origin HMAC signing weak: enabled={cfg.get('origin_hmac_signing')}, window={win}.", file_path, ln("origin_hmac_signing"))

    # EWF014
    gql_d = _parse_int(cfg.get("graphql_max_depth"), 999)
    if not (_is_true(cfg.get("openapi_schema_enforce")) and 1 <= gql_d <= 8):
        _add(findings, "EWF014", f"API/GraphQL edge validation weak: openapi={cfg.get('openapi_schema_enforce')}, graphql_max_depth={gql_d}.", file_path, ln("openapi_schema_enforce"))

    # EWF015
    if not (_is_true(cfg.get("leaked_credential_check")) and _is_true(cfg.get("credential_velocity_block"))):
        _add(findings, "EWF015", "Credential stuffing & leaked credential checks must be enabled.", file_path, ln("leaked_credential_check"))

    # EWF016
    if not (_is_true(cfg.get("edge_log_pii_scrubbing")) and _is_true(cfg.get("redact_auth_cookie_headers"))):
        _add(findings, "EWF016", "Edge Logpush PII & auth/cookie header redaction must be enabled.", file_path, ln("edge_log_pii_scrubbing"))

    # EWF017
    cdate = cfg.get("compatibility_date", "")
    if not (re.fullmatch(r"202[6-9]-\d{2}-\d{2}", cdate) and _is_true(cfg.get("forbid_dynamic_eval"))):
        _add(findings, "EWF017", f"Worker runtime pinning unsafe: compatibility_date='{cdate}', forbid_dynamic_eval={cfg.get('forbid_dynamic_eval')}.", file_path, ln("compatibility_date"))

    # EWF018
    if not (_is_true(cfg.get("fail_closed_waf")) and _is_true(cfg.get("require_hmac_edge_ledger"))):
        _add(findings, "EWF018", "Fail-closed WAF mode and HMAC-SHA256 edge security ledger must be enabled.", file_path, ln("fail_closed_waf"))

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    score = 100
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        score -= SEVERITY_PENALTY.get(f.severity, 2)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "score": score,
        "grade": grade,
        "release_blocked": counts["CRITICAL"] > 0 or score < 80,
        "total_findings": len(findings),
        "severity_counts": counts,
        "rule_ids": sorted({f.rule_id for f in findings}),
    }


def to_sarif_210(findings: list[AuditFinding], source_uri: str = "wrangler_edge_sec.toml") -> dict[str, Any]:
    rules_sarif = [
        {
            "id": r.rule_id,
            "name": r.rule_id,
            "shortDescription": {"text": r.title},
            "help": {"text": f"{r.remediation} ({r.cwe} | {r.standard_ref})"},
            "properties": {"severity": r.severity, "cwe": r.cwe, "standard_ref": r.standard_ref},
        }
        for r in RULES.values()
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path or source_uri},
                        "region": {"startLine": f.line},
                    }
                }
            ],
            "properties": {"severity": f.severity, "cwe": f.cwe, "remediation": f.remediation},
        }
        for f in findings
    ]
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules_sarif,
                    }
                },
                "results": results,
            }
        ],
    }


def hardened_reference_config() -> str:
    return """# Laabe Studio 2027 Edge Security: Cloudflare Workers, WAF & Bot Defense Reference (LS-202)
compatibility_date = "2027-01-15"
forbid_dynamic_eval = true
ssl_mode = "full_strict"
min_tls_version = "1.3"
hsts_preload = true
authenticated_origin_pulls_mtls = true
origin_direct_public_access = false
cf_api_token = "vault://secret/data/edge/cf_api_token"
turnstile_secret = "worker-secret://TURNSTILE_SECRET_KEY"
origin_hmac_secret = "kms://edge-origin-hmac-key"
waf_managed_mode = "block"
waf_anomaly_threshold = 25
edge_rate_limit_enabled = true
auth_rpm_limit = 30
composite_rate_key = true
bot_management_enabled = true
ja4_fingerprinting = true
bot_block_score = 15
bot_challenge_score = 35
turnstile_server_verify = true
turnstile_replay_protection = true
block_imds_169_254 = true
block_rfc1918_egress = true
fetch_host_allowlist = true
strict_csp_enabled = true
csp_allow_unsafe_eval = false
nosniff_header = true
x_frame_options = "DENY"
max_request_body_bytes = 524288
max_json_depth = 20
worker_cpu_ms_limit = 30
max_subrequests = 25
strip_unkeyed_headers = true
bypass_cache_on_auth = true
normalize_url_paths = true
origin_hmac_signing = true
hmac_replay_window_seconds = 180
constant_time_hmac = true
openapi_schema_enforce = true
graphql_max_depth = 6
leaked_credential_check = true
credential_velocity_block = true
edge_log_pii_scrubbing = true
redact_auth_cookie_headers = true
fail_closed_waf = true
require_hmac_edge_ledger = true
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Edge Security: Cloudflare Workers, WAF & Bot Defense Auditor (EWF001-EWF018)")
    parser.add_argument("config", nargs="?", help="Path to edge security config file")
    parser.add_argument("--sarif", help="Output OASIS SARIF 2.1.0 path")
    parser.add_argument("--demo", action="store_true", help="Audit built-in hardened reference config")
    args = parser.parse_args(argv)

    if args.demo or not args.config:
        text = hardened_reference_config()
        src = "hardened_reference_edge_sec.toml"
    else:
        p = Path(args.config)
        text = p.read_text(encoding="utf-8")
        src = str(p)

    findings = audit_edge_security_config(text, src)
    scorecard = compute_readiness_score(findings)
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(to_sarif_210(findings, src), indent=2), encoding="utf-8")
    print(json.dumps({"scorecard": scorecard, "findings": [f.to_dict() for f in findings]}, indent=2))
    return 1 if scorecard["release_blocked"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
