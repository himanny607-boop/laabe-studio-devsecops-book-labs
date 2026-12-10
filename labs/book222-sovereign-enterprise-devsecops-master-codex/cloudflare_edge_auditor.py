"""Domain 1 Auditor: Cloudflare Workers, D1 SQLite Edge Database, R2 Object
Storage, WAF, Authenticated Origin Pulls (mTLS), and Zero-Trust Service Bindings.

Implements 12 deterministic rules: CF-EDGE-001 through CF-EDGE-012.
Zero third-party dependencies. Compatible with Python 3.11+.
"""

from __future__ import annotations

import re
from typing import Any

from core_engine import (
    FW_EU_DORA,
    FW_EU_NIS2,
    FW_HIPAA,
    FW_ISO27001,
    FW_PCI_DSS,
    FW_SOC2,
    Finding,
    FrameworkControl,
    Severity,
)

DOMAIN_NAME = "CLOUDFLARE_EDGE_SERVERLESS"
MIN_COMPATIBILITY_DATE = "2025-01-01"
MAX_PRESIGNED_TTL_SECONDS = 900
MAX_WORKER_CPU_MS = 50000

SECRET_KEY_PATTERN = re.compile(
    r"(SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|ACCESS_KEY|AUTH_KEY|SIGNING_KEY)",
    re.IGNORECASE,
)
SECRET_VALUE_PATTERN = re.compile(
    r"(sk_live_|ghp_|github_pat_|AKIA[0-9A-Z]{16}|-----BEGIN .*PRIVATE KEY-----|cfut_|xoxb-)",
)
SQL_INTERPOLATION_PATTERN = re.compile(
    r"(\$\{[^}]+\}|%\([a-zA-Z0-9_]+\)s|\+\s*[a-zA-Z_][a-zA-Z0-9_.]*\s*\+|f['\"][^'\"]*(SELECT|INSERT|UPDATE|DELETE))",
    re.IGNORECASE,
)
ALLOWED_SOVEREIGN_JURISDICTIONS = {"eu", "fedramp", "us-sovereign", "uk-sovereign"}


def audit_cloudflare_edge(config: dict[str, Any]) -> list[Finding]:
    """Audit Cloudflare Workers, D1, R2, WAF, mTLS, and Zero-Trust configuration."""
    findings: list[Finding] = []
    edge = config.get("cloudflare_edge", config)
    file_path = str(edge.get("source_file", "wrangler.toml"))

    workers = edge.get("workers", [])
    d1_databases = edge.get("d1_databases", [])
    r2_buckets = edge.get("r2_buckets", [])
    waf = edge.get("waf", {})
    origin_security = edge.get("origin_security", {})
    access_policies = edge.get("zero_trust_access", [])

    # CF-EDGE-001..003: Workers Isolate Hardening, Secret Isolation & Binding Boundaries
    for idx, worker in enumerate(workers, start=1):
        w_name = str(worker.get("name", f"worker-{idx}"))
        w_env = str(worker.get("environment", "production")).lower()
        compat_date = str(worker.get("compatibility_date", ""))
        compat_flags = [str(f) for f in worker.get("compatibility_flags", [])]

        # CF-EDGE-001: Compatibility date freshness & safe flags
        if not compat_date or compat_date < MIN_COMPATIBILITY_DATE or "unsafe_eval" in compat_flags:
            findings.append(
                Finding(
                    rule_id="CF-EDGE-001",
                    domain=DOMAIN_NAME,
                    title="Cloudflare Worker Isolate Runtime Stale or Unsafe Eval Enabled",
                    severity=Severity.HIGH,
                    resource=f"worker/{w_name}",
                    message=(
                        f"Worker '{w_name}' has compatibility_date='{compat_date or 'missing'}' "
                        f"(minimum required {MIN_COMPATIBILITY_DATE}) or enables unsafe compatibility flags {compat_flags}."
                    ),
                    remediation=(
                        f"Pin compatibility_date >= '{MIN_COMPATIBILITY_DATE}', remove 'unsafe_eval', "
                        "and enforce explicit V8 isolate hardening flags."
                    ),
                    file_path=file_path,
                    line=idx * 10,
                    frameworks=(
                        FrameworkControl(FW_ISO27001, "A.8.9", "Configuration management for runtime sandboxes"),
                        FrameworkControl(FW_SOC2, "CC7.1", "System configuration and vulnerability hardening"),
                        FrameworkControl(FW_EU_DORA, "Art.9(2)", "ICT systems security and runtime resilience"),
                    ),
                )
            )

        # CF-EDGE-002: Plaintext secrets in wrangler vars
        plaintext_vars = worker.get("vars", {}) or {}
        leaked_keys: list[str] = []
        for var_key, var_val in plaintext_vars.items():
            val_str = str(var_val)
            if SECRET_KEY_PATTERN.search(str(var_key)) or SECRET_VALUE_PATTERN.search(val_str):
                leaked_keys.append(str(var_key))
        if leaked_keys:
            findings.append(
                Finding(
                    rule_id="CF-EDGE-002",
                    domain=DOMAIN_NAME,
                    title="Plaintext Secret Material Exposed in Cloudflare Worker Vars",
                    severity=Severity.CRITICAL,
                    resource=f"worker/{w_name}",
                    message=(
                        f"Worker '{w_name}' embeds sensitive material in plaintext vars: {', '.join(sorted(leaked_keys))}."
                    ),
                    remediation=(
                        "Remove credentials from wrangler.toml [vars] and provision via Cloudflare Secrets Store "
                        "or 'wrangler secret put' with short-lived OIDC-rotated tokens."
                    ),
                    file_path=file_path,
                    line=idx * 10 + 2,
                    frameworks=(
                        FrameworkControl(FW_SOC2, "CC6.1", "Logical access and secret credential protection"),
                        FrameworkControl(FW_PCI_DSS, "Req.3.5", "Protect cryptographic keys and authentication secrets"),
                        FrameworkControl(FW_ISO27001, "A.8.24", "Use of cryptography and secret isolation"),
                        FrameworkControl(FW_HIPAA, "164.312(a)(2)(iv)", "Encryption of sensitive credentials"),
                    ),
                )
            )

        # CF-EDGE-003: Cross-environment binding leakage & missing CPU/Smart Placement guardrails
        bindings = worker.get("bindings", []) or []
        cpu_ms = worker.get("limits", {}).get("cpu_ms") if isinstance(worker.get("limits"), dict) else None
        cross_env_bindings = [
            str(b.get("target", b.get("name", "")))
            for b in bindings
            if w_env == "production"
            and any(tag in str(b.get("target", "")).lower() for tag in ("staging", "dev", "sandbox", "test"))
        ]
        if cross_env_bindings or not cpu_ms or int(cpu_ms) > MAX_WORKER_CPU_MS:
            findings.append(
                Finding(
                    rule_id="CF-EDGE-003",
                    domain=DOMAIN_NAME,
                    title="Worker Cross-Environment Binding Leakage or Unbounded CPU Execution",
                    severity=Severity.HIGH if cross_env_bindings else Severity.MEDIUM,
                    resource=f"worker/{w_name}",
                    message=(
                        f"Worker '{w_name}' violates environment isolation (cross-env bindings={cross_env_bindings}) "
                        f"or lacks bounded limits.cpu_ms (configured={cpu_ms})."
                    ),
                    remediation=(
                        "Segregate production bindings from non-production KV/D1/R2 namespaces and configure "
                        f"explicit limits.cpu_ms <= {MAX_WORKER_CPU_MS} with Smart Placement where appropriate."
                    ),
                    file_path=file_path,
                    line=idx * 10 + 4,
                    frameworks=(
                        FrameworkControl(FW_ISO27001, "A.8.31", "Separation of development, test and production environments"),
                        FrameworkControl(FW_SOC2, "CC8.1", "Change and environment boundary segregation"),
                        FrameworkControl(FW_EU_DORA, "Art.10", "Detection and resource exhaustion containment"),
                    ),
                )
            )

    # CF-EDGE-004..006: Cloudflare D1 SQLite Edge Database Security
    for idx, db in enumerate(d1_databases, start=1):
        db_name = str(db.get("database_name", db.get("binding", f"d1-{idx}")))
        queries = [str(q) for q in db.get("sample_queries", [])]
        parameterized_enforced = bool(db.get("parameterized_queries_enforced", True))
        unsafe_queries = [q for q in queries if SQL_INTERPOLATION_PATTERN.search(q)]

        # CF-EDGE-004: D1 SQL injection via unparameterized string interpolation
        if not parameterized_enforced or unsafe_queries:
            findings.append(
                Finding(
                    rule_id="CF-EDGE-004",
                    domain=DOMAIN_NAME,
                    title="Cloudflare D1 Unparameterized SQL Query Interpolation Detected",
                    severity=Severity.CRITICAL,
                    resource=f"d1/{db_name}",
                    message=(
                        f"D1 database '{db_name}' permits unparameterized SQL execution "
                        f"(enforced={parameterized_enforced}, unsafe_query_count={len(unsafe_queries)})."
                    ),
                    remediation=(
                        "Enforce env.DB.prepare('SELECT ... WHERE id = ?').bind(param) for every D1 query "
                        "and block template-literal SQL concatenation in static CI checks."
                    ),
                    file_path=file_path,
                    line=100 + idx * 5,
                    frameworks=(
                        FrameworkControl(FW_PCI_DSS, "Req.6.2.4", "Prevent SQL injection vulnerabilities in software"),
                        FrameworkControl(FW_ISO27001, "A.8.28", "Secure coding and input validation"),
                        FrameworkControl(FW_SOC2, "CC6.1", "Prevent unauthorized data access via injection"),
                        FrameworkControl(FW_HIPAA, "164.312(c)(1)", "Integrity controls against unauthorized alteration"),
                    ),
                )
            )

        # CF-EDGE-005: D1 Multi-Tenant Isolation Missing
        multi_tenant = bool(db.get("multi_tenant", True))
        isolation_mode = str(db.get("tenant_isolation_mode", "none")).lower()
        tenant_guard = bool(db.get("tenant_id_guard_enforced", False))
        if multi_tenant and isolation_mode not in {"database_per_tenant", "strict_tenant_scoped_views"} and not tenant_guard:
            findings.append(
                Finding(
                    rule_id="CF-EDGE-005",
                    domain=DOMAIN_NAME,
                    title="Cloudflare D1 Multi-Tenant Partitioning Boundary Missing",
                    severity=Severity.HIGH,
                    resource=f"d1/{db_name}",
                    message=(
                        f"Multi-tenant D1 database '{db_name}' uses isolation_mode='{isolation_mode}' "
                        "without database-per-tenant sharding or mandatory tenant_id predicate guard."
                    ),
                    remediation=(
                        "Adopt Cloudflare D1 database-per-tenant isolation for regulated workloads or enforce "
                        "a signed JWT tenant_id wrapper on every prepared statement."
                    ),
                    file_path=file_path,
                    line=100 + idx * 5 + 1,
                    frameworks=(
                        FrameworkControl(FW_HIPAA, "164.312(a)(1)", "Multi-tenant access isolation for ePHI"),
                        FrameworkControl(FW_SOC2, "CC6.3", "Role-based and tenant-scoped access control"),
                        FrameworkControl(FW_ISO27001, "A.8.3", "Information access restriction"),
                    ),
                )
            )

        # CF-EDGE-006: D1 Time Travel Backup & Sovereign Jurisdiction Residency
        time_travel = bool(db.get("time_travel_enabled", False))
        jurisdiction = str(db.get("jurisdiction", "")).lower()
        sovereign_required = bool(db.get("sovereign_residency_required", True))
        if not time_travel or (sovereign_required and jurisdiction not in ALLOWED_SOVEREIGN_JURISDICTIONS):
            findings.append(
                Finding(
                    rule_id="CF-EDGE-006",
                    domain=DOMAIN_NAME,
                    title="Cloudflare D1 Time Travel Recovery or Sovereign Jurisdiction Unconfigured",
                    severity=Severity.HIGH,
                    resource=f"d1/{db_name}",
                    message=(
                        f"D1 database '{db_name}' has time_travel_enabled={time_travel} and "
                        f"jurisdiction='{jurisdiction or 'global'}' (expected one of {sorted(ALLOWED_SOVEREIGN_JURISDICTIONS)})."
                    ),
                    remediation=(
                        "Enable D1 Time Travel point-in-time recovery and pin database jurisdiction to 'eu' "
                        "or approved sovereign regions with automated encrypted snapshot export."
                    ),
                    file_path=file_path,
                    line=100 + idx * 5 + 2,
                    frameworks=(
                        FrameworkControl(FW_EU_DORA, "Art.12", "Backup policies and restoration procedures"),
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(c)", "Business continuity and backup management"),
                        FrameworkControl(FW_HIPAA, "164.308(a)(7)", "Data backup and disaster recovery plan"),
                    ),
                )
            )

    # CF-EDGE-007..009: Cloudflare R2 Object Storage Sovereignty
    for idx, bucket in enumerate(r2_buckets, start=1):
        b_name = str(bucket.get("bucket_name", f"r2-{idx}"))
        r2_dev_public = bool(bucket.get("r2_dev_subdomain_enabled", False))
        anonymous_read = bool(bucket.get("public_anonymous_read", False))

        # CF-EDGE-007: Public r2.dev subdomain or anonymous read
        if r2_dev_public or anonymous_read:
            findings.append(
                Finding(
                    rule_id="CF-EDGE-007",
                    domain=DOMAIN_NAME,
                    title="Cloudflare R2 Bucket Exposed via Public r2.dev Subdomain or Anonymous Read",
                    severity=Severity.CRITICAL,
                    resource=f"r2/{b_name}",
                    message=(
                        f"R2 bucket '{b_name}' exposes public access (r2_dev_subdomain_enabled={r2_dev_public}, "
                        f"public_anonymous_read={anonymous_read}), bypassing WAF and Zero-Trust authentication."
                    ),
                    remediation=(
                        "Disable the managed r2.dev public URL, revoke anonymous read, and mediate all object "
                        "access through an authenticated Worker binding or Cloudflare Access custom domain."
                    ),
                    file_path=file_path,
                    line=200 + idx * 5,
                    frameworks=(
                        FrameworkControl(FW_SOC2, "CC6.1", "Prevent public exposure of confidential storage"),
                        FrameworkControl(FW_PCI_DSS, "Req.1.3", "Restrict public network access to sensitive stores"),
                        FrameworkControl(FW_ISO27001, "A.8.12", "Data leakage prevention"),
                        FrameworkControl(FW_HIPAA, "164.312(a)(1)", "Technical safeguards against unauthorized disclosure"),
                    ),
                )
            )

        # CF-EDGE-008: Presigned URL TTL & Wildcard CORS with write methods
        presigned_ttl = int(bucket.get("presigned_url_max_ttl_seconds", 0))
        cors_rules = bucket.get("cors_rules", []) or []
        unsafe_cors = False
        for rule in cors_rules:
            origins = [str(o) for o in rule.get("allowed_origins", [])]
            methods = {str(m).upper() for m in rule.get("allowed_methods", [])}
            if "*" in origins and (methods.intersection({"PUT", "POST", "DELETE"}) or bool(rule.get("allow_credentials", False))):
                unsafe_cors = True
        if presigned_ttl > MAX_PRESIGNED_TTL_SECONDS or unsafe_cors:
            findings.append(
                Finding(
                    rule_id="CF-EDGE-008",
                    domain=DOMAIN_NAME,
                    title="Cloudflare R2 Presigned URL Excessive TTL or Permissive Write CORS",
                    severity=Severity.HIGH,
                    resource=f"r2/{b_name}",
                    message=(
                        f"R2 bucket '{b_name}' permits presigned_url_max_ttl_seconds={presigned_ttl} "
                        f"(ceiling {MAX_PRESIGNED_TTL_SECONDS}s) or wildcard mutating CORS (unsafe_cors={unsafe_cors})."
                    ),
                    remediation=(
                        f"Cap presigned URL validity to <= {MAX_PRESIGNED_TTL_SECONDS} seconds, bind exact "
                        "Content-Type/SHA-256 headers, and restrict CORS origins to explicit sovereign domains."
                    ),
                    file_path=file_path,
                    line=200 + idx * 5 + 1,
                    frameworks=(
                        FrameworkControl(FW_SOC2, "CC6.6", "Boundary protection and session/token lifetime limits"),
                        FrameworkControl(FW_ISO27001, "A.8.20", "Network and API endpoint security controls"),
                        FrameworkControl(FW_PCI_DSS, "Req.6.4", "Web application and cross-origin protections"),
                    ),
                )
            )

        # CF-EDGE-009: R2 Retention Lock, Event Audit Logging & Jurisdictional Pinning
        audit_logpush = bool(bucket.get("event_audit_logpush_enabled", False))
        jurisdiction = str(bucket.get("jurisdiction", "")).lower()
        object_lock = bool(bucket.get("object_lock_retention_enabled", False))
        if not audit_logpush or not object_lock or jurisdiction not in ALLOWED_SOVEREIGN_JURISDICTIONS:
            findings.append(
                Finding(
                    rule_id="CF-EDGE-009",
                    domain=DOMAIN_NAME,
                    title="Cloudflare R2 Immutable Audit Logging, Object Lock, or Residency Missing",
                    severity=Severity.HIGH,
                    resource=f"r2/{b_name}",
                    message=(
                        f"R2 bucket '{b_name}' lacks complete sovereignty controls: "
                        f"event_audit_logpush={audit_logpush}, object_lock={object_lock}, jurisdiction='{jurisdiction or 'none'}'."
                    ),
                    remediation=(
                        "Enable R2 event notifications/Logpush to an immutable SIEM vault, activate WORM "
                        "object retention policies, and pin sovereign bucket jurisdiction."
                    ),
                    file_path=file_path,
                    line=200 + idx * 5 + 2,
                    frameworks=(
                        FrameworkControl(FW_EU_DORA, "Art.10", "Logging and anomalous activity detection"),
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(b)", "Incident handling and forensic traceability"),
                        FrameworkControl(FW_ISO27001, "A.8.15", "Logging and audit trail retention"),
                        FrameworkControl(FW_SOC2, "CC7.2", "Continuous monitoring of storage access events"),
                    ),
                )
            )

    # CF-EDGE-010: Edge WAF Managed OWASP Enforcement
    if waf:
        owasp_enabled = bool(waf.get("owasp_ruleset_enabled", False))
        waf_mode = str(waf.get("action_mode", "log")).lower()
        rate_limiting = bool(waf.get("rate_limiting_enabled", False))
        if not owasp_enabled or waf_mode != "block" or not rate_limiting:
            findings.append(
                Finding(
                    rule_id="CF-EDGE-010",
                    domain=DOMAIN_NAME,
                    title="Cloudflare Edge WAF Not Enforcing Blocking Mode or Rate Limiting",
                    severity=Severity.HIGH,
                    resource=f"waf/{waf.get('zone', 'primary-zone')}",
                    message=(
                        f"Edge WAF zone '{waf.get('zone', 'primary-zone')}' has owasp_ruleset_enabled={owasp_enabled}, "
                        f"action_mode='{waf_mode}', rate_limiting_enabled={rate_limiting}."
                    ),
                    remediation=(
                        "Enable Cloudflare Managed Ruleset + OWASP Core Ruleset in 'block' mode and deploy "
                        "adaptive edge rate-limiting rules on authentication and API routes."
                    ),
                    file_path=file_path,
                    line=300,
                    frameworks=(
                        FrameworkControl(FW_PCI_DSS, "Req.6.4.1", "Automated technical solution detecting and preventing web attacks"),
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(a)", "Network and information system security policies"),
                        FrameworkControl(FW_SOC2, "CC6.6", "Perimeter threat filtering"),
                    ),
                )
            )

    # CF-EDGE-011: Authenticated Origin Pulls (mTLS) / Tunnel Cloaking
    if origin_security:
        mtls_enabled = bool(origin_security.get("authenticated_origin_pulls_mtls", False))
        tunnel_cloaking = bool(origin_security.get("cloudflare_tunnel_cloaking", False))
        direct_ip_exposed = bool(origin_security.get("direct_origin_ip_exposed", False))
        if direct_ip_exposed or (not mtls_enabled and not tunnel_cloaking):
            findings.append(
                Finding(
                    rule_id="CF-EDGE-011",
                    domain=DOMAIN_NAME,
                    title="Origin Server Exposed to Direct IP Bypass Without mTLS or Tunnel Cloaking",
                    severity=Severity.CRITICAL,
                    resource=f"origin/{origin_security.get('origin_host', 'primary-origin')}",
                    message=(
                        f"Origin '{origin_security.get('origin_host', 'primary-origin')}' lacks mandatory "
                        f"mTLS Authenticated Origin Pulls ({mtls_enabled}) or Cloudflare Tunnel cloaking "
                        f"({tunnel_cloaking}), or exposes direct IP ({direct_ip_exposed})."
                    ),
                    remediation=(
                        "Enforce per-hostname Authenticated Origin Pulls with enterprise client CA mTLS "
                        "or migrate origin ingress to outbound-only Cloudflare Tunnel with zero public inbound ports."
                    ),
                    file_path=file_path,
                    line=310,
                    frameworks=(
                        FrameworkControl(FW_PCI_DSS, "Req.1.2", "Network security controls blocking direct origin bypass"),
                        FrameworkControl(FW_EU_DORA, "Art.9(1)", "Protection of network connections and perimeter integrity"),
                        FrameworkControl(FW_ISO27001, "A.8.22", "Segregation of networks"),
                    ),
                )
            )

    # CF-EDGE-012: Zero-Trust Access & Authenticated Service Bindings
    for idx, policy in enumerate(access_policies, start=1):
        app_name = str(policy.get("application", f"edge-app-{idx}"))
        auth_required = bool(policy.get("zero_trust_access_enforced", False))
        service_binding_auth = bool(policy.get("service_binding_jwt_verified", False))
        bypass_everyone = bool(policy.get("allow_everyone_bypass", False))
        if bypass_everyone or (not auth_required and not service_binding_auth):
            findings.append(
                Finding(
                    rule_id="CF-EDGE-012",
                    domain=DOMAIN_NAME,
                    title="Cloudflare Zero-Trust Access or Service Binding Authentication Bypass",
                    severity=Severity.CRITICAL if bypass_everyone else Severity.HIGH,
                    resource=f"access/{app_name}",
                    message=(
                        f"Edge application '{app_name}' lacks Zero-Trust Access enforcement "
                        f"(access={auth_required}, service_binding_jwt={service_binding_auth}, bypass_everyone={bypass_everyone})."
                    ),
                    remediation=(
                        "Enforce Cloudflare Access IdP policies with phishing-resistant MFA and verify "
                        "signed Cf-Access-Jwt-Assertion headers inside every protected Worker and Service Binding."
                    ),
                    file_path=file_path,
                    line=320 + idx,
                    frameworks=(
                        FrameworkControl(FW_SOC2, "CC6.1", "Zero-trust identity verification on all privileged endpoints"),
                        FrameworkControl(FW_ISO27001, "A.8.5", "Secure authentication and MFA enforcement"),
                        FrameworkControl(FW_EU_NIS2, "Art.21(2)(j)", "Multi-factor authentication and continuous verification"),
                        FrameworkControl(FW_HIPAA, "164.312(d)", "Person or entity authentication"),
                    ),
                )
            )

    return findings
