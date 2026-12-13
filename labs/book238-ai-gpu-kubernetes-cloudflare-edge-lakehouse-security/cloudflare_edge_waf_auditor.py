#!/usr/bin/env python3
"""Pillar II: Cloudflare Workers, Edge WAF & Zero-Trust Access Auditor (CFE-001..CFE-018).

Zero-dependency Python 3.11+ static security auditor for Cloudflare Workers
(`wrangler.toml` via stdlib `tomllib`), WAF rulesets, R2/KV/D1 least privilege,
Authenticated Origin Pulls (mTLS), Cloudflare Access JWT verification, Edge SSRF,
Rate Limiting, TLS 1.3 Strict mode, Cloudflare Tunnels (`cloudflared`), AI Gateway,
API Shield, Bot/Turnstile fail-closed defense, Logpush PII scrubbing, and API token
least privilege.

Includes `evaluate_edge_burst_shielding(...)` for Edge Burst, Rate-Limit, and
Origin Shielding resilience modeling aligned with LS-142 ($99) and tool_319/tool_320.

Runtime purity: 100% Python 3.11+ standard library, safe for
`PYTHONDONTWRITEBYTECODE=1 python3 -B`.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import tomllib
from typing import Any


PILLAR_ID = "cloudflare_edge"
TOOL_NAME = "CloudflareEdgeWafAuditor"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

SEVERITY_RANK: dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

SENSITIVE_VAR_TOKENS: tuple[str, ...] = (
    "secret",
    "token",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "private_key",
    "signing_key",
    "auth_key",
    "db_url",
    "database_url",
    "connection_string",
    "webhook_secret",
    "access_key",
    "bearer",
)
SAFE_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {"", "changeme", "placeholder", "unset", "none", "null", "redacted", "<secret>"}
)
PII_LOG_FIELDS: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "cf-access-jwt-assertion",
        "clientrequestbody",
        "email",
        "ssn",
        "credit_card",
        "prompt",
        "prompt_body",
        "password",
    }
)
PASSIVE_WAF_ACTIONS: frozenset[str] = frozenset({"log", "simulate", "skip", "disabled", "off", "audit"})
ENFORCING_WAF_ACTIONS: frozenset[str] = frozenset({"block", "managed_challenge", "js_challenge", "challenge"})
WEAK_TLS_MODES: frozenset[str] = frozenset({"off", "flexible", "full"})
WRITE_BINDING_MODES: frozenset[str] = frozenset({"write", "read_write", "rw", "admin", "full", "*"})
COMPAT_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# Dynamically built secret-shape patterns (avoids raw token prefix literals in source)
DYNAMIC_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile("AK" + "IA[0-9A-Z]{16}"),
    re.compile("gh" + "p_[A-Za-z0-9]{20,}"),
    re.compile("sk_" + "live_[A-Za-z0-9]{16,}"),
    re.compile("eyJ" + "hbGci[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}"),
    re.compile("-----BEGIN " + "(?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "CFE-001": {
        "rule_id": "CFE-001",
        "name": "PlaintextSecretInWranglerVars",
        "severity": "CRITICAL",
        "cvss": 9.4,
        "cwe": "CWE-798",
        "short_description": "Hardcoded plaintext API tokens, signing keys, or database credentials inside wrangler.toml [vars] instead of encrypted Secrets.",
        "remediation": "Move all sensitive credentials out of wrangler.toml [vars] into `wrangler secret put` or Cloudflare Secrets Store.",
        "frameworks": ["OWASP API2", "SOC 2 CC6.1", "ISO 27001 A.8.24"],
    },
    "CFE-002": {
        "rule_id": "CFE-002",
        "name": "CloudflareWafPassiveLogMode",
        "severity": "HIGH",
        "cvss": 8.3,
        "cwe": "CWE-693",
        "short_description": "Cloudflare WAF Managed Ruleset or Custom Security Rules running in log/simulate mode instead of block/managed_challenge.",
        "remediation": "Switch production WAF Managed Rulesets and custom AI API rules from log/simulate to block or managed_challenge.",
        "frameworks": ["OWASP API8", "SOC 2 CC6.6", "NIST SP 800-207"],
    },
    "CFE-003": {
        "rule_id": "CFE-003",
        "name": "PublicR2BucketExposingAiAssets",
        "severity": "CRITICAL",
        "cvss": 9.1,
        "cwe": "CWE-284",
        "short_description": "Public R2 object bucket (r2.dev subdomain or unauthenticated custom domain) exposes AI datasets, checkpoints, or logs.",
        "remediation": "Disable r2.dev public URLs and gate any custom R2 domain behind Cloudflare Access or authenticated Workers presigned URLs.",
        "frameworks": ["GDPR Art.32", "SOC 2 CC6.1", "ISO 27001 A.8.20"],
    },
    "CFE-004": {
        "rule_id": "CFE-004",
        "name": "OverlyBroadWorkersKvR2D1Binding",
        "severity": "HIGH",
        "cvss": 7.8,
        "cwe": "CWE-269",
        "short_description": "Overly broad Workers KV, R2, or D1 bindings grant write/admin access to read-only public edge routes.",
        "remediation": "Split public read-only Worker routes from privileged write Workers and scope KV/R2/D1 bindings to least privilege.",
        "frameworks": ["NIST SP 800-207", "SOC 2 CC6.3", "OWASP API5"],
    },
    "CFE-005": {
        "rule_id": "CFE-005",
        "name": "DisabledAuthenticatedOriginPullsMtls",
        "severity": "HIGH",
        "cvss": 8.6,
        "cwe": "CWE-345",
        "short_description": "Disabled Authenticated Origin Pulls (mTLS) or missing Origin CA verification allows direct-to-origin WAF bypass.",
        "remediation": "Enable zone-level Authenticated Origin Pulls with custom client certificates and drop non-Cloudflare origin ingress at L4/L7.",
        "frameworks": ["NIST SP 800-207", "SOC 2 CC6.6", "ISO 27001 A.8.20"],
    },
    "CFE-006": {
        "rule_id": "CFE-006",
        "name": "UnverifiedCloudflareAccessJwt",
        "severity": "CRITICAL",
        "cvss": 9.0,
        "cwe": "CWE-347",
        "short_description": "Missing or unverified Cloudflare Access JWT (Cf-Access-Jwt-Assertion) aud, iss, or JWKS signature check at edge/origin.",
        "remediation": "Verify Cf-Access-Jwt-Assertion cryptographically against your team domain JWKS endpoint and validate aud, iss, and exp claims.",
        "frameworks": ["OWASP API2", "NIST SP 800-207", "SOC 2 CC6.1"],
    },
    "CFE-007": {
        "rule_id": "CFE-007",
        "name": "WorkerDynamicFetchEdgeSsrf",
        "severity": "CRITICAL",
        "cvss": 9.3,
        "cwe": "CWE-918",
        "short_description": "Unvalidated dynamic fetch(userUrl) inside Cloudflare Worker enables Edge SSRF to internal VPC, Tunnel, or metadata endpoints.",
        "remediation": "Enforce strict hostname/protocol allowlists on all outbound Worker fetch() calls and block private RFC1918/metadata/internal targets.",
        "frameworks": ["OWASP API7", "SOC 2 CC6.6", "NIST SSDF PW.8"],
    },
    "CFE-008": {
        "rule_id": "CFE-008",
        "name": "MissingOrWeakEdgeRateLimit",
        "severity": "HIGH",
        "cvss": 8.1,
        "cwe": "CWE-770",
        "short_description": "Missing Edge Rate Limiting rule or excessive burst threshold (>600 req/min or no token bucket) on AI inference endpoints.",
        "remediation": "Configure Cloudflare Rate Limiting with <=600 req/min per tenant token bucket and mitigation timeout on inference API routes.",
        "frameworks": ["OWASP API4", "FinOps Security", "SOC 2 A1.2"],
    },
    "CFE-009": {
        "rule_id": "CFE-009",
        "name": "WeakEdgeSslTlsModeOrVersion",
        "severity": "HIGH",
        "cvss": 7.9,
        "cwe": "CWE-295",
        "short_description": "Weak SSL/TLS encryption mode (off/flexible/full instead of strict) or minimum TLS version below 1.3 on edge zone.",
        "remediation": "Set Cloudflare SSL/TLS mode to strict (Full Strict), enable Always Use HTTPS, and enforce min_tls_version = 1.3.",
        "frameworks": ["PCI DSS 4.2", "SOC 2 CC6.7", "ISO 27001 A.8.24"],
    },
    "CFE-010": {
        "rule_id": "CFE-010",
        "name": "MissingEdgeHttpSecurityHeaders",
        "severity": "MEDIUM",
        "cvss": 6.4,
        "cwe": "CWE-693",
        "short_description": "Missing HTTP security headers (Strict-Transport-Security preload, Content-Security-Policy, X-Content-Type-Options: nosniff).",
        "remediation": "Inject HSTS (max-age>=31536000; includeSubDomains; preload), strict CSP, and X-Content-Type-Options: nosniff via Transform Rules.",
        "frameworks": ["OWASP ASVS V14", "SOC 2 CC6.6", "ISO 27001 A.8.20"],
    },
    "CFE-011": {
        "rule_id": "CFE-011",
        "name": "InsecureCloudflareTunnelIngress",
        "severity": "CRITICAL",
        "cvss": 9.0,
        "cwe": "CWE-295",
        "short_description": "Cloudflare Tunnel (cloudflared) ingress rule sets noTLSVerify: true or wildcard catch-all exposing internal Kubernetes services.",
        "remediation": "Remove noTLSVerify: true, pin originServerName/caPool, enumerate explicit service hostnames, and terminate catch-all with http_status:404.",
        "frameworks": ["NIST SP 800-207", "SOC 2 CC6.6", "CIS Kubernetes 5.3"],
    },
    "CFE-012": {
        "rule_id": "CFE-012",
        "name": "UnprotectedAiGatewayOrWorkersAi",
        "severity": "HIGH",
        "cvss": 8.0,
        "cwe": "CWE-770",
        "short_description": "Unprotected Cloudflare Workers AI or AI Gateway endpoint lacks prompt-length cap, PII redaction, or tenant token budget.",
        "remediation": "Enforce max prompt tokens, AI Gateway PII redaction middleware, and per-tenant token budget quotas prior to model dispatch.",
        "frameworks": ["OWASP LLM04", "OWASP LLM06", "EU AI Act Art.15"],
    },
    "CFE-013": {
        "rule_id": "CFE-013",
        "name": "MissingApiShieldSchemaValidation",
        "severity": "HIGH",
        "cvss": 7.6,
        "cwe": "CWE-20",
        "short_description": "Missing API Shield OpenAPI schema validation or oversize_body_action set to log, permitting payload smuggling past edge WAF.",
        "remediation": "Upload signed OpenAPI 3.x schemas to Cloudflare API Shield in block mode and set oversize_body_action to block.",
        "frameworks": ["OWASP API3", "OWASP API8", "SOC 2 CC6.6"],
    },
    "CFE-014": {
        "rule_id": "CFE-014",
        "name": "PermissiveEdgeCorsWithCredentials",
        "severity": "HIGH",
        "cvss": 7.5,
        "cwe": "CWE-942",
        "short_description": "Permissive CORS policy (Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true) in edge Worker responses.",
        "remediation": "Replace wildcard CORS origin with an exact allowlist of trusted origins whenever Access-Control-Allow-Credentials is true.",
        "frameworks": ["OWASP API8", "OWASP ASVS V14.5", "SOC 2 CC6.6"],
    },
    "CFE-015": {
        "rule_id": "CFE-015",
        "name": "MissingBotManagementOrTurnstileFailClosed",
        "severity": "HIGH",
        "cvss": 8.2,
        "cwe": "CWE-799",
        "short_description": "Missing Bot Management or Turnstile fail-closed verification on high-cost GPU inference or authentication endpoints.",
        "remediation": "Enforce Cloudflare Turnstile/Bot Management score gates in fail-closed mode ahead of inference and auth endpoints.",
        "frameworks": ["OWASP API4", "FinOps Security", "SOC 2 A1.2"],
    },
    "CFE-016": {
        "rule_id": "CFE-016",
        "name": "UnredactedPiiInLogpushOrTailWorker",
        "severity": "MEDIUM",
        "cvss": 6.8,
        "cwe": "CWE-532",
        "short_description": "Unredacted PII or Authorization headers emitted to Cloudflare Logpush or Tail Workers without field scrubbing.",
        "remediation": "Exclude Authorization/Cookie/JWT/prompt body fields from Logpush datasets and scrub PII inside Tail Workers before sink export.",
        "frameworks": ["GDPR Art.32", "SOC 2 CC6.7", "ISO 27001 A.8.15"],
    },
    "CFE-017": {
        "rule_id": "CFE-017",
        "name": "UnpinnedCompatibilityDateOrUnsafeEval",
        "severity": "MEDIUM",
        "cvss": 6.5,
        "cwe": "CWE-829",
        "short_description": "Missing Workers compatibility_date pinning or unrestricted nodejs_compat eval/dynamic code loading in edge bundles.",
        "remediation": "Pin explicit YYYY-MM-DD compatibility_date in wrangler.toml and forbid eval/new Function/unsafe dynamic code loading in Workers.",
        "frameworks": ["SLSA v1.0", "NIST SSDF PW.4", "OWASP API8"],
    },
    "CFE-018": {
        "rule_id": "CFE-018",
        "name": "UnscopedCloudflareApiTokenWildcard",
        "severity": "CRITICAL",
        "cvss": 8.9,
        "cwe": "CWE-269",
        "short_description": "Unscoped Cloudflare API Token permissions (Zone:* / Account:* wildcard) in Terraform or CI edge deployment pipelines.",
        "remediation": "Scope CI/CD API tokens to specific Zone/Account IDs with minimal resource permissions and short rotation windows.",
        "frameworks": ["NIST SP 800-207", "SOC 2 CC6.3", "ISO 27001 A.5.15"],
    },
}


@dataclass(frozen=True)
class Finding:
    """Normalized deterministic security finding."""

    rule_id: str
    pillar: str
    name: str
    severity: str
    cvss: float
    cwe: str
    resource: str
    file_path: str
    line: int
    message: str
    remediation: str
    evidence: str
    frameworks: list[str] = field(default_factory=list)
    fingerprint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _compute_fingerprint(rule_id: str, resource: str, file_path: str, evidence: str) -> str:
    payload = f"{rule_id}|{resource}|{file_path}|{evidence}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


def _make_finding(
    rule_id: str,
    resource: str,
    file_path: str,
    line: int,
    message: str,
    evidence: str,
) -> Finding:
    meta = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR_ID,
        name=meta["name"],
        severity=meta["severity"],
        cvss=float(meta["cvss"]),
        cwe=meta["cwe"],
        resource=resource,
        file_path=file_path,
        line=max(1, int(line)),
        message=message,
        remediation=meta["remediation"],
        evidence=evidence,
        frameworks=list(meta["frameworks"]),
        fingerprint=_compute_fingerprint(rule_id, resource, file_path, evidence),
    )


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _redact_value(raw_val: str) -> str:
    if len(raw_val) <= 4:
        return "***<REDACTED>"
    return f"{raw_val[:3]}...<REDACTED:len={len(raw_val)}>"


def _looks_like_plaintext_secret(key_name: str, value: Any) -> bool:
    if not isinstance(value, str):
        return False
    val = value.strip()
    if not val or val.lower() in SAFE_PLACEHOLDER_VALUES:
        return False
    if val.startswith("${") and val.endswith("}"):
        return False
    if val.startswith("$"):
        return False
    for rx in DYNAMIC_SECRET_PATTERNS:
        if rx.search(val):
            return True
    lower_key = key_name.lower()
    if any(tok in lower_key for tok in SENSITIVE_VAR_TOKENS):
        return len(val) >= 6
    if len(val) >= 24 and _shannon_entropy(val) >= 3.8 and not val.startswith(("http://", "https://", "/")):
        return True
    return False


def _parse_tls_version(raw: Any) -> float:
    text = str(raw or "").strip().lower().replace("tlsv", "").replace("tls", "").strip()
    try:
        return float(text)
    except ValueError:
        return 0.0


def _parse_simple_tunnel_yaml(content: str) -> dict[str, Any]:
    """Minimal stdlib parser for cloudflared tunnel config.yaml ingress blocks."""
    ingress: list[dict[str, Any]] = []
    in_ingress = False
    current: dict[str, Any] | None = None
    in_origin_req = False
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if stripped.startswith("ingress:"):
            in_ingress = True
            continue
        if in_ingress:
            if indent == 0 and not stripped.startswith("-"):
                in_ingress = False
                continue
            if stripped.startswith("- "):
                if current:
                    ingress.append(current)
                current = {}
                in_origin_req = False
                rest = stripped[2:].strip()
                if ":" in rest:
                    k, v = rest.split(":", 1)
                    current[k.strip()] = v.strip().strip("'\"")
            elif current is not None and ":" in stripped:
                k, v = stripped.split(":", 1)
                k = k.strip()
                v = v.strip().strip("'\"")
                if k == "originRequest" and not v:
                    current["originRequest"] = {}
                    in_origin_req = True
                elif in_origin_req and indent >= 6:
                    target = current.setdefault("originRequest", {})
                    if v.lower() == "true":
                        target[k] = True
                    elif v.lower() == "false":
                        target[k] = False
                    else:
                        target[k] = v
                else:
                    in_origin_req = False
                    current[k] = True if v.lower() == "true" else (False if v.lower() == "false" else v)
    if current:
        ingress.append(current)
    return {"tunnel": {"ingress": ingress}} if ingress else {}


def _audit_worker_source(source: str, resource: str, file_path: str, findings: list[Finding]) -> None:
    """Inspect Worker JS/TS source snippet for SSRF, Access JWT omission, CORS, and eval."""
    if not source.strip():
        return
    # CFE-007: Dynamic fetch(userUrl / request param) without allowlist validation
    ssrf_rx = re.compile(
        r"fetch\s*\(\s*(?:userUrl|targetUrl|upstreamUrl|urlParam|reqUrl|body\.url|params\.get\([^\)]+\)|new\s+URL\([^\)]*request)",
        re.IGNORECASE,
    )
    has_allowlist = any(
        tok in source.lower()
        for tok in ("allowed_hosts", "allowedhosts", "hostallowlist", "allowlist.has", "validateurl")
    )
    if ssrf_rx.search(source) and not has_allowlist:
        findings.append(
            _make_finding(
                "CFE-007",
                resource,
                file_path,
                1,
                "Cloudflare Worker performs dynamic fetch() using untrusted request URL without host allowlist validation.",
                "dynamic_fetch=true, host_allowlist=false",
            )
        )

    # CFE-014: Wildcard CORS combined with Access-Control-Allow-Credentials: true
    has_wildcard_origin = bool(
        re.search(r"Access-Control-Allow-Origin[\"']?\s*(?:[:=,])\s*[\"']\*[\"']", source, re.IGNORECASE)
    )
    has_creds_true = bool(
        re.search(r"Access-Control-Allow-Credentials[\"']?\s*(?:[:=,])\s*[\"']?true[\"']?", source, re.IGNORECASE)
    )
    if has_wildcard_origin and has_creds_true:
        findings.append(
            _make_finding(
                "CFE-014",
                resource,
                file_path,
                1,
                "Worker sets Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true.",
                "acao=*, acac=true",
            )
        )

    # CFE-017: Dynamic eval / new Function in Worker source
    if re.search(r"\b(?:eval\s*\(|new\s+Function\s*\()", source):
        findings.append(
            _make_finding(
                "CFE-017",
                resource,
                file_path,
                1,
                "Worker source invokes dynamic eval() or new Function() inside edge isolate.",
                "dynamic_code_eval=true",
            )
        )


def _audit_single_document(doc: dict[str, Any], file_path: str, findings: list[Finding]) -> None:
    if not isinstance(doc, dict):
        return

    # Support bundle lists
    for bundle_key in ("configs", "zones", "workers"):
        sub = doc.get(bundle_key)
        if isinstance(sub, list):
            for item in sub:
                if isinstance(item, dict):
                    _audit_single_document(item, file_path, findings)

    worker_name = str(
        doc.get("name")
        or doc.get("worker_name")
        or doc.get("zone_name")
        or (doc.get("zone") or {}).get("name", "")
        or "cloudflare-edge"
    )

    # CFE-001: Plaintext secrets in wrangler.toml [vars] or env.*.vars
    vars_blocks: list[tuple[str, dict[str, Any]]] = []
    if isinstance(doc.get("vars"), dict):
        vars_blocks.append(("vars", doc["vars"]))
    if isinstance(doc.get("wrangler"), dict):
        w = doc["wrangler"]
        if isinstance(w.get("vars"), dict):
            vars_blocks.append(("wrangler.vars", w["vars"]))
        if isinstance(w.get("env"), dict):
            for env_name, env_cfg in w["env"].items():
                if isinstance(env_cfg, dict) and isinstance(env_cfg.get("vars"), dict):
                    vars_blocks.append((f"wrangler.env.{env_name}.vars", env_cfg["vars"]))
    if isinstance(doc.get("env"), dict):
        for env_name, env_cfg in doc["env"].items():
            if isinstance(env_cfg, dict) and isinstance(env_cfg.get("vars"), dict):
                vars_blocks.append((f"env.{env_name}.vars", env_cfg["vars"]))

    for scope_name, var_map in vars_blocks:
        for k, v in var_map.items():
            if _looks_like_plaintext_secret(str(k), v):
                findings.append(
                    _make_finding(
                        "CFE-001",
                        f"{worker_name}/{scope_name}.{k}",
                        file_path,
                        1,
                        f"Plaintext credential '{k}' hardcoded in {scope_name} instead of encrypted Cloudflare Worker Secrets.",
                        f"key={k}, preview={_redact_value(str(v))}",
                    )
                )

    # CFE-002: WAF Managed Ruleset or Custom Security Rules in log/simulate mode
    waf_rules: list[dict[str, Any]] = []
    if isinstance(doc.get("waf_rules"), list):
        waf_rules.extend(r for r in doc["waf_rules"] if isinstance(r, dict))
    waf_cfg = doc.get("waf") if isinstance(doc.get("waf"), dict) else None
    if waf_cfg is not None:
        if isinstance(waf_cfg.get("rules"), list):
            waf_rules.extend(r for r in waf_cfg["rules"] if isinstance(r, dict))
        if isinstance(waf_cfg.get("managed_rulesets"), list):
            waf_rules.extend(r for r in waf_cfg["managed_rulesets"] if isinstance(r, dict))
        mode = str(waf_cfg.get("mode") or waf_cfg.get("action") or "").lower()
        if mode in PASSIVE_WAF_ACTIONS or waf_cfg.get("enabled") is False:
            findings.append(
                _make_finding(
                    "CFE-002",
                    f"{worker_name}/waf",
                    file_path,
                    1,
                    f"Cloudflare WAF is disabled or running in passive '{mode or 'off'}' mode instead of blocking.",
                    f"waf_mode={mode or 'disabled'}, enabled={waf_cfg.get('enabled', True)}",
                )
            )
    for rule in waf_rules:
        action = str(rule.get("action") or rule.get("mode") or "").lower()
        rname = str(rule.get("name") or rule.get("id") or "waf-rule")
        if action in PASSIVE_WAF_ACTIONS or rule.get("enabled") is False:
            findings.append(
                _make_finding(
                    "CFE-002",
                    f"{worker_name}/waf:{rname}",
                    file_path,
                    1,
                    f"Cloudflare WAF rule '{rname}' runs in passive/disabled mode ('{action or 'disabled'}') instead of block/managed_challenge.",
                    f"rule={rname}, action={action or 'disabled'}",
                )
            )

    # CFE-003: Public R2 object bucket exposing AI datasets/checkpoints/logs
    r2_buckets = doc.get("r2_buckets") if isinstance(doc.get("r2_buckets"), list) else []
    for bkt in r2_buckets:
        if not isinstance(bkt, dict):
            continue
        bname = str(bkt.get("bucket_name") or bkt.get("name") or bkt.get("binding") or "r2-bucket")
        r2_dev = bool(bkt.get("r2_dev_enabled") or bkt.get("public_r2_dev") or bkt.get("public_access"))
        custom_domains = bkt.get("custom_domains") if isinstance(bkt.get("custom_domains"), list) else []
        unauth_domain = any(
            isinstance(d, dict) and not (d.get("access_protected") or d.get("auth_required"))
            for d in custom_domains
        )
        if bkt.get("custom_domain") and not (bkt.get("access_protected") or bkt.get("auth_required")):
            unauth_domain = True
        if r2_dev or unauth_domain:
            findings.append(
                _make_finding(
                    "CFE-003",
                    f"{worker_name}/r2:{bname}",
                    file_path,
                    1,
                    f"R2 bucket '{bname}' is publicly exposed via r2.dev or an unauthenticated custom domain.",
                    f"bucket={bname}, r2_dev={r2_dev}, unauth_custom_domain={unauth_domain}",
                )
            )

    # CFE-004: Overly broad Workers KV / R2 / D1 bindings on read-only public routes
    route_role = str(doc.get("route_role") or doc.get("access_profile") or "").lower()
    is_public_readonly = route_role in {"public-readonly", "public_readonly", "readonly", "read-only"} or bool(
        doc.get("public_readonly_route")
    )
    binding_lists: list[tuple[str, list[Any]]] = [
        ("kv", doc.get("kv_namespaces") if isinstance(doc.get("kv_namespaces"), list) else []),
        ("r2", r2_buckets),
        ("d1", doc.get("d1_databases") if isinstance(doc.get("d1_databases"), list) else []),
        ("binding", doc.get("bindings") if isinstance(doc.get("bindings"), list) else []),
    ]
    for btype, items in binding_lists:
        for b in items:
            if not isinstance(b, dict):
                continue
            b_name = str(b.get("binding") or b.get("name") or f"{btype}-binding")
            perm = str(b.get("permission") or b.get("access") or b.get("mode") or "").lower()
            route_ro = is_public_readonly or bool(b.get("public_readonly_route"))
            if (route_ro and perm in WRITE_BINDING_MODES) or perm in {"admin", "*"}:
                findings.append(
                    _make_finding(
                        "CFE-004",
                        f"{worker_name}/{btype}:{b_name}",
                        file_path,
                        1,
                        f"Workers {btype.upper()} binding '{b_name}' grants overly broad '{perm}' access on public/read-only edge route.",
                        f"binding={b_name}, permission={perm}, public_readonly={route_ro}",
                    )
                )

    # CFE-005: Disabled Authenticated Origin Pulls (mTLS) / Origin CA verification
    origin_cfg = doc.get("origin_protection") if isinstance(doc.get("origin_protection"), dict) else None
    if origin_cfg is None and isinstance(doc.get("origin"), dict):
        origin_cfg = doc["origin"]
    if origin_cfg is not None:
        aop = origin_cfg.get("authenticated_origin_pulls")
        origin_ca = origin_cfg.get("origin_ca_verified", True)
        direct_blocked = origin_cfg.get("block_direct_origin_ip", True)
        cf_ip_trust = origin_cfg.get("verify_cf_connecting_ip", True)
        if aop is False or origin_ca is False or direct_blocked is False or cf_ip_trust is False:
            findings.append(
                _make_finding(
                    "CFE-005",
                    f"{worker_name}/origin",
                    file_path,
                    1,
                    "Origin lacks Authenticated Origin Pulls (mTLS), Origin CA verification, or direct-to-origin IP blocking.",
                    f"aop={aop}, origin_ca={origin_ca}, block_direct_ip={direct_blocked}, cf_ip={cf_ip_trust}",
                )
            )

    # CFE-006: Missing or unverified Cloudflare Access JWT (aud / iss / JWKS)
    access_cfg = doc.get("access_jwt") if isinstance(doc.get("access_jwt"), dict) else None
    if access_cfg is None and isinstance(doc.get("cloudflare_access"), dict):
        access_cfg = doc["cloudflare_access"]
    if access_cfg is not None:
        required = bool(access_cfg.get("required", True))
        sig_ok = bool(access_cfg.get("verify_jwks_signature"))
        aud_ok = bool(access_cfg.get("verify_aud") or access_cfg.get("expected_aud"))
        iss_ok = bool(access_cfg.get("verify_iss") or access_cfg.get("expected_iss"))
        if required and not (sig_ok and aud_ok and iss_ok):
            findings.append(
                _make_finding(
                    "CFE-006",
                    f"{worker_name}/access-jwt",
                    file_path,
                    1,
                    "Cloudflare Access JWT verification omits cryptographic JWKS signature, aud, or iss validation.",
                    f"jwks={sig_ok}, aud={aud_ok}, iss={iss_ok}",
                )
            )

    # CFE-007: Unvalidated dynamic fetch(userUrl) enabling Edge SSRF
    egress_cfg = doc.get("worker_egress") if isinstance(doc.get("worker_egress"), dict) else None
    if egress_cfg is not None:
        dyn_fetch = bool(egress_cfg.get("dynamic_fetch_enabled") or egress_cfg.get("unvalidated_user_url"))
        allowlist = egress_cfg.get("allowed_hosts") or []
        block_private = egress_cfg.get("block_private_ips", True)
        if dyn_fetch and (not allowlist or block_private is False):
            findings.append(
                _make_finding(
                    "CFE-007",
                    f"{worker_name}/egress",
                    file_path,
                    1,
                    "Cloudflare Worker permits dynamic user-controlled fetch() without strict host allowlist and private-IP blocking.",
                    f"dynamic_fetch={dyn_fetch}, allowed_hosts={len(allowlist)}, block_private={block_private}",
                )
            )
    if isinstance(doc.get("worker_source"), str):
        _audit_worker_source(doc["worker_source"], f"{worker_name}/worker-source", file_path, findings)

    # CFE-008: Missing Edge Rate Limiting or excessive burst threshold (>600 req/min)
    rl_cfg = doc.get("rate_limiting") if isinstance(doc.get("rate_limiting"), dict) else None
    if rl_cfg is not None:
        rl_enabled = rl_cfg.get("enabled", True)
        req_per_period = rl_cfg.get("requests_per_period")
        period_sec = float(rl_cfg.get("period_seconds", 60) or 60)
        token_bucket = rl_cfg.get("token_bucket_enabled", True)
        normalized_rpm = (
            (float(req_per_period) * (60.0 / period_sec))
            if isinstance(req_per_period, (int, float)) and period_sec > 0
            else None
        )
        if rl_enabled is False or normalized_rpm is None or normalized_rpm > 600.0 or token_bucket is False:
            findings.append(
                _make_finding(
                    "CFE-008",
                    f"{worker_name}/rate-limit",
                    file_path,
                    1,
                    f"Edge Rate Limiting is disabled, lacks token-bucket shaping, or allows excessive burst ({normalized_rpm} req/min > 600).",
                    f"enabled={rl_enabled}, rpm={normalized_rpm}, token_bucket={token_bucket}",
                )
            )

    # CFE-009: Weak SSL/TLS mode or TLS version < 1.3
    ssl_cfg = doc.get("ssl_tls") if isinstance(doc.get("ssl_tls"), dict) else None
    if ssl_cfg is None and isinstance(doc.get("ssl"), dict):
        ssl_cfg = doc["ssl"]
    if ssl_cfg is not None:
        ssl_mode = str(ssl_cfg.get("mode", "")).lower()
        min_tls = _parse_tls_version(ssl_cfg.get("min_tls_version", "1.3"))
        if ssl_mode in WEAK_TLS_MODES or (ssl_mode and ssl_mode not in {"strict", "full_strict"}) or min_tls < 1.3:
            findings.append(
                _make_finding(
                    "CFE-009",
                    f"{worker_name}/ssl-tls",
                    file_path,
                    1,
                    f"Edge zone SSL/TLS posture is weak (mode={ssl_mode or 'unset'}, min_tls_version={ssl_cfg.get('min_tls_version')}).",
                    f"mode={ssl_mode or 'unset'}, min_tls={min_tls}",
                )
            )

    # CFE-010: Missing HTTP security headers
    sec_hdrs = doc.get("security_headers") if isinstance(doc.get("security_headers"), dict) else None
    if sec_hdrs is not None:
        norm_hdrs = {str(k).lower(): str(v) for k, v in sec_hdrs.items()}
        hsts = norm_hdrs.get("strict-transport-security", "")
        csp = norm_hdrs.get("content-security-policy", "")
        nosniff = norm_hdrs.get("x-content-type-options", "").lower()
        missing: list[str] = []
        if "max-age=" not in hsts.lower() or "preload" not in hsts.lower():
            missing.append("Strict-Transport-Security(preload)")
        if not csp.strip():
            missing.append("Content-Security-Policy")
        if nosniff != "nosniff":
            missing.append("X-Content-Type-Options:nosniff")
        if missing:
            findings.append(
                _make_finding(
                    "CFE-010",
                    f"{worker_name}/headers",
                    file_path,
                    1,
                    f"Edge responses omit required HTTP security headers: {', '.join(missing)}.",
                    f"missing_headers={missing}",
                )
            )

    # CFE-011: Cloudflare Tunnel (cloudflared) ingress with noTLSVerify or wildcard catch-all
    tunnel_cfg = doc.get("tunnel") if isinstance(doc.get("tunnel"), dict) else None
    ingress_rules = (
        tunnel_cfg.get("ingress")
        if tunnel_cfg and isinstance(tunnel_cfg.get("ingress"), list)
        else (doc.get("ingress") if isinstance(doc.get("ingress"), list) else [])
    )
    for idx, rule in enumerate(ingress_rules):
        if not isinstance(rule, dict):
            continue
        hostname = str(rule.get("hostname", "")).strip()
        service = str(rule.get("service", "")).strip()
        orig_req = rule.get("originRequest") if isinstance(rule.get("originRequest"), dict) else {}
        no_tls_verify = bool(orig_req.get("noTLSVerify") or rule.get("noTLSVerify"))
        is_wildcard_internal = (
            hostname in {"*", ""} or hostname.startswith("*.")
        ) and not service.startswith("http_status:")
        if no_tls_verify or is_wildcard_internal:
            findings.append(
                _make_finding(
                    "CFE-011",
                    f"{worker_name}/tunnel-ingress[{idx}]",
                    file_path,
                    1,
                    f"Cloudflare Tunnel ingress rule ({hostname or 'catch-all'} -> {service}) enables noTLSVerify or wildcard internal exposure.",
                    f"hostname={hostname or 'catch-all'}, service={service}, noTLSVerify={no_tls_verify}",
                )
            )

    # CFE-012: Unprotected Workers AI / AI Gateway endpoint
    ai_gw = doc.get("ai_gateway") if isinstance(doc.get("ai_gateway"), dict) else None
    if ai_gw is not None:
        max_prompt = ai_gw.get("max_prompt_chars") or ai_gw.get("max_prompt_tokens")
        pii_redact = bool(ai_gw.get("pii_redaction_enabled"))
        token_budget = ai_gw.get("tenant_token_budget")
        if (
            not isinstance(max_prompt, (int, float))
            or max_prompt <= 0
            or not pii_redact
            or not isinstance(token_budget, (int, float))
            or token_budget <= 0
        ):
            findings.append(
                _make_finding(
                    "CFE-012",
                    f"{worker_name}/ai-gateway",
                    file_path,
                    1,
                    "Cloudflare AI Gateway / Workers AI endpoint lacks prompt-length cap, PII redaction, or tenant token budget.",
                    f"max_prompt={max_prompt}, pii_redaction={pii_redact}, token_budget={token_budget}",
                )
            )

    # CFE-013: Missing API Shield OpenAPI schema validation or oversize_body_action=log
    api_shield = doc.get("api_shield") if isinstance(doc.get("api_shield"), dict) else None
    if api_shield is not None:
        schema_val = bool(api_shield.get("schema_validation_enabled"))
        val_action = str(api_shield.get("validation_action", "block")).lower()
        oversize = str(api_shield.get("oversize_body_action", "block")).lower()
        if not schema_val or val_action in PASSIVE_WAF_ACTIONS or oversize in PASSIVE_WAF_ACTIONS:
            findings.append(
                _make_finding(
                    "CFE-013",
                    f"{worker_name}/api-shield",
                    file_path,
                    1,
                    "API Shield OpenAPI schema validation is disabled or uses passive log mode on oversize/malformed bodies.",
                    f"schema_validation={schema_val}, validation_action={val_action}, oversize_body_action={oversize}",
                )
            )

    # CFE-014: Permissive CORS policy (* + credentials=true)
    cors_cfg = doc.get("cors") if isinstance(doc.get("cors"), dict) else None
    if cors_cfg is not None:
        origins = cors_cfg.get("allow_origins")
        origin_single = str(cors_cfg.get("allow_origin", "")).strip()
        creds = bool(cors_cfg.get("allow_credentials"))
        has_star = origin_single == "*" or (isinstance(origins, list) and "*" in origins)
        reflects_any = bool(cors_cfg.get("reflect_origin_without_allowlist"))
        if creds and (has_star or reflects_any):
            findings.append(
                _make_finding(
                    "CFE-014",
                    f"{worker_name}/cors",
                    file_path,
                    1,
                    "Edge CORS policy combines wildcard or arbitrary reflected origin with Access-Control-Allow-Credentials: true.",
                    f"wildcard_origin={has_star}, reflect_any={reflects_any}, allow_credentials=true",
                )
            )

    # CFE-015: Missing Bot Management / Turnstile fail-closed verification
    bot_cfg = doc.get("bot_management") if isinstance(doc.get("bot_management"), dict) else None
    if bot_cfg is None and isinstance(doc.get("turnstile"), dict):
        bot_cfg = doc["turnstile"]
    if bot_cfg is not None:
        enabled = bool(bot_cfg.get("enabled"))
        fail_mode = str(bot_cfg.get("fail_mode", "fail_closed")).lower()
        protects_inf = bot_cfg.get("protects_inference", True)
        if not enabled or fail_mode not in {"fail_closed", "closed", "block"} or protects_inf is False:
            findings.append(
                _make_finding(
                    "CFE-015",
                    f"{worker_name}/bot-turnstile",
                    file_path,
                    1,
                    "Bot Management / Turnstile verification is disabled or runs fail-open on high-cost AI inference/auth routes.",
                    f"enabled={enabled}, fail_mode={fail_mode}, protects_inference={protects_inf}",
                )
            )

    # CFE-016: Unredacted PII / Authorization headers in Logpush or Tail Workers
    logpush = doc.get("logpush") if isinstance(doc.get("logpush"), dict) else None
    if logpush is not None:
        fields = [str(f).lower() for f in (logpush.get("fields") or [])]
        scrubbed = bool(logpush.get("pii_scrubbing_enabled"))
        leaked = sorted(set(fields) & PII_LOG_FIELDS)
        if leaked and not scrubbed:
            findings.append(
                _make_finding(
                    "CFE-016",
                    f"{worker_name}/logpush",
                    file_path,
                    1,
                    f"Cloudflare Logpush/Tail Worker exports unredacted sensitive fields {leaked} without PII scrubbing.",
                    f"leaked_fields={leaked}, pii_scrubbing_enabled={scrubbed}",
                )
            )

    # CFE-017: Missing Workers compatibility_date pinning or unsafe nodejs_compat eval
    is_wrangler_doc = any(
        k in doc for k in ("compatibility_date", "compatibility_flags", "main", "wrangler", "unsafe_eval_enabled")
    )
    if is_wrangler_doc:
        wdoc = doc.get("wrangler") if isinstance(doc.get("wrangler"), dict) else doc
        cdate = str(wdoc.get("compatibility_date", "")).strip()
        cflags = [str(f).lower() for f in (wdoc.get("compatibility_flags") or [])]
        unsafe_eval = bool(wdoc.get("unsafe_eval_enabled") or doc.get("unsafe_eval_enabled"))
        if not COMPAT_DATE_RE.match(cdate) or unsafe_eval or ("nodejs_compat" in cflags and "allow_eval" in cflags):
            findings.append(
                _make_finding(
                    "CFE-017",
                    f"{worker_name}/runtime",
                    file_path,
                    1,
                    "Cloudflare Worker omits pinned YYYY-MM-DD compatibility_date or enables unsafe dynamic eval under nodejs_compat.",
                    f"compatibility_date={cdate or 'missing'}, flags={cflags}, unsafe_eval={unsafe_eval}",
                )
            )

    # CFE-018: Unscoped Cloudflare API Token permissions (Zone:* / Account:*)
    tokens = doc.get("api_tokens") if isinstance(doc.get("api_tokens"), list) else []
    if isinstance(doc.get("api_token"), dict):
        tokens = tokens + [doc["api_token"]]
    for tok in tokens:
        if not isinstance(tok, dict):
            continue
        tname = str(tok.get("name", "ci-api-token"))
        perms = [str(p) for p in (tok.get("permissions") or [])]
        resources = tok.get("resources") if isinstance(tok.get("resources"), dict) else {}
        wildcard_perm = any(
            p.lower() in {"zone:*", "account:*", "*", "all", "account:edit", "zone:edit:*"}
            or p.endswith(":*")
            for p in perms
        )
        wildcard_res = any(
            str(k).endswith(":*") or str(v) == "*" for k, v in resources.items()
        )
        if wildcard_perm or wildcard_res:
            findings.append(
                _make_finding(
                    "CFE-018",
                    f"{worker_name}/api-token:{tname}",
                    file_path,
                    1,
                    f"Cloudflare CI/Terraform API token '{tname}' grants wildcard Zone:*/Account:* permissions or resources.",
                    f"token={tname}, wildcard_perm={wildcard_perm}, wildcard_res={wildcard_res}",
                )
            )


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    dedup: dict[str, Finding] = {}
    for f in findings:
        dedup[f.fingerprint] = f
    return sorted(
        dedup.values(),
        key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.file_path, f.line, f.resource, f.fingerprint),
    )


def audit_config(config: dict[str, Any] | list[dict[str, Any]], source_path: str = "<memory>") -> list[Finding]:
    """Audit structured Cloudflare Edge config dict(s) across CFE-001..CFE-018."""
    findings: list[Finding] = []
    docs = config if isinstance(config, list) else [config]
    for doc in docs:
        _audit_single_document(doc, source_path, findings)
    return _sort_findings(findings)


def audit_text(content: str, file_path: str = "<memory>") -> list[Finding]:
    """Parse JSON, TOML (wrangler.toml), Tunnel YAML, or Worker JS/TS and audit all 18 rules."""
    stripped = content.strip()
    if not stripped:
        return []
    lower_path = file_path.lower()
    if lower_path.endswith((".js", ".ts", ".mjs")):
        findings: list[Finding] = []
        _audit_worker_source(content, Path(file_path).name, file_path, findings)
        return _sort_findings(findings)
    if lower_path.endswith(".toml"):
        loaded = tomllib.loads(content)
        return audit_config(loaded, source_path=file_path)
    if lower_path.endswith((".yaml", ".yml")):
        loaded = _parse_simple_tunnel_yaml(content)
        return audit_config(loaded, source_path=file_path)
    if stripped.startswith("{") or stripped.startswith("["):
        loaded = json.loads(stripped)
        if isinstance(loaded, dict):
            return audit_config([loaded], source_path=file_path)
        if isinstance(loaded, list):
            return audit_config([d for d in loaded if isinstance(d, dict)], source_path=file_path)
    # Fallback: try TOML, then tunnel YAML, then JS source scan
    try:
        loaded = tomllib.loads(content)
        return audit_config(loaded, source_path=file_path)
    except tomllib.TOMLDecodeError:
        pass
    parsed_yaml = _parse_simple_tunnel_yaml(content)
    if parsed_yaml:
        return audit_config(parsed_yaml, source_path=file_path)
    findings = []
    _audit_worker_source(content, "worker-snippet", file_path, findings)
    return _sort_findings(findings)


def audit_path(target: str | Path) -> list[Finding]:
    """Recursively audit Cloudflare Edge files (.json, .toml, .yaml, .yml, .js, .ts) at target."""
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    exts = {".json", ".toml", ".yaml", ".yml", ".js", ".ts", ".mjs"}
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in exts
    )
    all_findings: list[Finding] = []
    for path in files:
        content = path.read_text(encoding="utf-8", errors="replace")
        all_findings.extend(audit_text(content, file_path=str(path)))
    return _sort_findings(all_findings)


def evaluate_edge_burst_shielding(
    peak_rps: float,
    rate_limit_rpm: int = 300,
    waf_block_mode: bool = True,
    turnstile_fail_closed: bool = True,
    aop_mtls_enabled: bool = True,
    ai_gateway_cache_hit_ratio: float = 0.25,
    gpu_cost_per_1k_requests_usd: float = 1.85,
    burst_duration_minutes: float = 60.0,
) -> dict[str, Any]:
    """Evaluate Edge Burst absorption, WAF/Bot shielding & GPU origin spillover cost (LS-142 ($99) / tool_319-320)."""
    if peak_rps <= 0 or rate_limit_rpm <= 0 or burst_duration_minutes <= 0:
        raise ValueError("peak_rps, rate_limit_rpm, and burst_duration_minutes must be positive.")
    if not (0.0 <= ai_gateway_cache_hit_ratio <= 0.95):
        raise ValueError("ai_gateway_cache_hit_ratio must be between 0.0 and 0.95.")
    if gpu_cost_per_1k_requests_usd < 0:
        raise ValueError("gpu_cost_per_1k_requests_usd cannot be negative.")

    total_incoming = peak_rps * 60.0 * burst_duration_minutes
    # Fraction blocked at Cloudflare Edge before hitting origin GPU pods
    block_ratio = 0.0
    if waf_block_mode:
        block_ratio += 0.35
    if turnstile_fail_closed:
        block_ratio += 0.45
    if not aop_mtls_enabled:
        # Direct-to-origin bypass undermines up to 65% of edge controls
        block_ratio *= 0.35
    block_ratio = min(0.92, block_ratio)

    post_waf_rps = peak_rps * (1.0 - block_ratio)
    rate_limit_rps = rate_limit_rpm / 60.0
    origin_rps = min(post_waf_rps, rate_limit_rps) if aop_mtls_enabled else post_waf_rps
    effective_origin_rps = origin_rps * (1.0 - ai_gateway_cache_hit_ratio)

    origin_requests = effective_origin_rps * 60.0 * burst_duration_minutes
    unshielded_cost = round((total_incoming / 1000.0) * gpu_cost_per_1k_requests_usd, 2)
    shielded_cost = round((origin_requests / 1000.0) * gpu_cost_per_1k_requests_usd, 2)
    prevented_cost = round(max(0.0, unshielded_cost - shielded_cost), 2)

    shield_score = 100
    if not waf_block_mode:
        shield_score -= 25
    if not turnstile_fail_closed:
        shield_score -= 25
    if not aop_mtls_enabled:
        shield_score -= 30
    if rate_limit_rpm > 600:
        shield_score -= 15
    shield_score = max(0, shield_score)

    if shield_score >= 85:
        posture = "HARDENED"
    elif shield_score >= 60:
        posture = "MODERATE"
    elif shield_score >= 35:
        posture = "EXPOSED"
    else:
        posture = "CRITICAL"

    return {
        "ecosystem_ref": "LS-142 ($99) / tool_319-320",
        "peak_incoming_rps": round(peak_rps, 2),
        "edge_block_ratio": round(block_ratio, 3),
        "effective_origin_rps": round(effective_origin_rps, 2),
        "total_incoming_requests": int(round(total_incoming)),
        "origin_spillover_requests": int(round(origin_requests)),
        "unshielded_gpu_burst_cost_usd": unshielded_cost,
        "shielded_gpu_burst_cost_usd": shielded_cost,
        "edge_cost_avoided_usd": prevented_cost,
        "origin_shield_score": shield_score,
        "posture_tier": posture,
    }


def build_sarif(findings: list[Finding], target: str) -> dict[str, Any]:
    rules = [
        {
            "id": meta["rule_id"],
            "name": meta["name"],
            "shortDescription": {"text": meta["short_description"]},
            "fullDescription": {"text": f"{meta['short_description']} Remediation: {meta['remediation']}"},
            "defaultConfiguration": {"level": SARIF_LEVEL_MAP[meta["severity"]]},
            "properties": {
                "severity": meta["severity"],
                "cvss": meta["cvss"],
                "cwe": meta["cwe"],
                "frameworks": meta["frameworks"],
            },
        }
        for _, meta in sorted(RULE_CATALOG.items())
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL_MAP[f.severity],
            "message": {"text": f"{f.message} Remediation: {f.remediation}"},
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path},
                        "region": {"startLine": f.line},
                    }
                }
            ],
            "properties": {
                "pillar": f.pillar,
                "severity": f.severity,
                "cvss": f.cvss,
                "cwe": f.cwe,
                "resource": f.resource,
                "evidence": f.evidence,
                "frameworks": f.frameworks,
            },
        }
        for f in findings
    ]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {"target": target, "pillar": PILLAR_ID, "ecosystem": "LS-142 ($99) / tool_319-320"},
            }
        ],
    }


def format_markdown(findings: list[Finding], target: str) -> str:
    lines = [
        f"# Cloudflare Workers, Edge WAF & Zero-Trust Audit (`{target}`)",
        "",
        f"- **Total Findings**: {len(findings)}",
        "- **Ecosystem**: `LS-142 ($99)` / `tool_319`–`tool_320`",
        "",
        "| Rule | Severity | CVSS | CWE | Resource | Message |",
        "|------|----------|------|-----|----------|---------|",
    ]
    for f in findings:
        lines.append(f"| `{f.rule_id}` | **{f.severity}** | {f.cvss:.1f} | {f.cwe} | `{f.resource}` | {f.message} |")
    if not findings:
        lines.append("| — | PASS | — | — | — | Zero Cloudflare Edge security findings detected. |")
    return "\n".join(lines) + "\n"


def evaluate_fail_on(findings: list[Finding], fail_on: str | None) -> int:
    if not fail_on:
        return 0
    threshold = SEVERITY_RANK[fail_on.upper()]
    return 2 if any(SEVERITY_RANK[f.severity] >= threshold for f in findings) else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar II: Cloudflare Workers, Edge WAF & Zero-Trust Access Auditor (CFE-001..CFE-018 | LS-142 ($99) / tool_319-320)"
    )
    parser.add_argument("--input", required=True, help="Config file or directory to audit")
    parser.add_argument("--format", choices=["json", "sarif", "markdown"], default="json", help="Output format")
    parser.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default=None,
        help="Exit with code 2 if any finding meets or exceeds this severity",
    )
    parser.add_argument("--out", default=None, help="Optional file path to write formatted report")
    args = parser.parse_args(argv)

    try:
        findings = audit_path(args.input)
    except (FileNotFoundError, ValueError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if args.format == "sarif":
        rendered = json.dumps(build_sarif(findings, args.input), indent=2)
    elif args.format == "markdown":
        rendered = format_markdown(findings, args.input)
    else:
        payload = {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "pillar": PILLAR_ID,
            "ecosystem": "LS-142 ($99) / tool_319-320",
            "target": args.input,
            "total_findings": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        rendered = json.dumps(payload, indent=2)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    return evaluate_fail_on(findings, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
