#!/usr/bin/env python3
"""
Book252 Module 1 — Cloudflare Workers, D1 & R2 Production Configuration Auditor.
Zero-dependency Python 3.11+ static auditor covering 18 edge-first SaaS rules
(CFW001-CFW018) with JSON and OASIS SARIF 2.1.0 CLI output.
"""
from __future__ import annotations

import argparse
import dataclasses
import datetime as _dt
import json
import re
import sys
from pathlib import Path
from typing import Any


@dataclasses.dataclass(frozen=True)
class AuditRule:
    rule_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    category: str
    title: str
    remediation: str


RULES: tuple[AuditRule, ...] = (
    AuditRule(
        "CFW001", "HIGH", "runtime",
        "Missing or stale Worker compatibility_date (< 2025-01-01)",
        "Pin compatibility_date to a verified 2026+ ISO date (e.g. '2026-10-01') to avoid legacy runtime quirks.",
    ),
    AuditRule(
        "CFW002", "CRITICAL", "secrets",
        "Plaintext secret or credential key exposed inside wrangler [vars]",
        "Remove sensitive keys from [vars] and inject via `wrangler secret put` or Cloudflare Secrets Store.",
    ),
    AuditRule(
        "CFW003", "MEDIUM", "performance",
        "Smart Placement not enabled for backend-heavy Worker talking to D1/R2",
        "Set `[placement] mode = \"smart\"` when Workers perform multiple round-trips to regional data stores.",
    ),
    AuditRule(
        "CFW004", "HIGH", "cost_control",
        "Missing or unsafe limits.cpu_ms bound allowing runaway CPU billing",
        "Configure `[limits] cpu_ms = 50` (or explicit SLA ceiling <= 30000 ms) to cap runaway loops.",
    ),
    AuditRule(
        "CFW005", "HIGH", "perimeter",
        "Production environment leaves workers_dev = true exposed outside WAF/Custom Domain",
        "Set `workers_dev = false` in production and route exclusively through Custom Domains with WAF enabled.",
    ),
    AuditRule(
        "CFW006", "MEDIUM", "observability",
        "Workers Observability disabled or head_sampling_rate out of valid range",
        "Enable `[observability] enabled = true` with `head_sampling_rate` in (0.0, 1.0].",
    ),
    AuditRule(
        "CFW007", "CRITICAL", "d1_database",
        "D1 binding missing valid UUID database_id or referencing dev/placeholder DB in production",
        "Assign an isolated production D1 UUID per environment and never share dev/staging databases.",
    ),
    AuditRule(
        "CFW008", "CRITICAL", "r2_storage",
        "R2 bucket allows unauthenticated r2.dev public domain or missing private access policy",
        "Disable public r2.dev domains for tenant assets; serve private objects via presigned URLs or authenticated Worker.",
    ),
    AuditRule(
        "CFW009", "HIGH", "rate_limiting",
        "Missing or overly permissive edge Rate Limiting binding (> 10,000 req/min)",
        "Bind a Cloudflare Rate Limiter with strict per-tenant / per-IP quotas (e.g., 100-1000 req/60s).",
    ),
    AuditRule(
        "CFW010", "MEDIUM", "runtime",
        "Unsafe or experimental compatibility_flags enabled in production",
        "Remove experimental/unsafe flags (such as `unsafe_eval` or `no_global_navigator`) from production configs.",
    ),
    AuditRule(
        "CFW011", "HIGH", "queues",
        "Cloudflare Queue consumer missing dead_letter_queue or explicit max_retries",
        "Attach a `dead_letter_queue` and cap `max_retries` (1..10) to prevent poison-pill message loss.",
    ),
    AuditRule(
        "CFW012", "MEDIUM", "queues",
        "Queue consumer batch size (> 100) or batch timeout (> 60s) exceeds safe edge bounds",
        "Keep `max_batch_size <= 100` and `max_batch_timeout <= 60` seconds to stay well within Worker CPU/memory limits.",
    ),
    AuditRule(
        "CFW013", "MEDIUM", "scheduling",
        "Invalid or sub-minute cron trigger expression risking D1 write contention",
        "Use valid 5-field cron schedules and stagger maintenance crons away from peak tenant write windows.",
    ),
    AuditRule(
        "CFW014", "CRITICAL", "cors",
        "Insecure CORS wildcard '*' combined with Access-Control-Allow-Credentials: true",
        "Explicitly allowlist trusted origins when credentials are enabled; never combine `*` with credentials.",
    ),
    AuditRule(
        "CFW015", "HIGH", "isolation",
        "Production environment lacks dedicated [env.production] isolation block",
        "Separate staging and production bindings via explicit `[env.production]` blocks with distinct D1/R2 resources.",
    ),
    AuditRule(
        "CFW016", "MEDIUM", "headers",
        "Missing mandatory HTTP security headers (HSTS, CSP, X-Content-Type-Options, Referrer-Policy)",
        "Attach strict HSTS, CSP, `X-Content-Type-Options: nosniff`, and `Referrer-Policy` at the Worker response layer.",
    ),
    AuditRule(
        "CFW017", "HIGH", "consistency",
        "Workers KV namespace misused for strong-consistency financial ledger or atomic counters",
        "Migrate strong-consistency state (billing ledgers, quotas, locks) from eventually consistent KV to D1 or Durable Objects.",
    ),
    AuditRule(
        "CFW018", "HIGH", "d1_database",
        "D1 binding missing migrations_dir or unguarded schema drift policy",
        "Specify `migrations_dir = \"migrations\"` on every D1 binding and gate schema changes in CI.",
    ),
)

RULE_INDEX: dict[str, AuditRule] = {r.rule_id: r for r in RULES}

SENSITIVE_VAR_RE = re.compile(
    r"(SECRET|API_?KEY|TOKEN|PASSWORD|PASSWD|PRIVATE_?KEY|AUTH_?KEY|SIGNING_?KEY|JWT_?KEY|WEBHOOK_?KEY|DB_?PASS|ACCESS_?KEY)",
    re.IGNORECASE,
)
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
DEV_DB_RE = re.compile(r"(dev|local|test|sandbox|staging|placeholder|changeme|todo)", re.IGNORECASE)
CRON_FIELD_RE = re.compile(r"^(\*|\d+(-\d+)?(,\d+(-\d+)?)*)(/\d+)?$")
UNSAFE_COMPAT_FLAGS = frozenset({
    "unsafe_eval",
    "unsafe_wasm_codegen",
    "experimental",
    "allow_eval",
})
REQUIRED_SEC_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
)


@dataclasses.dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    category: str
    message: str
    location: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return dataclasses.asdict(self)


def _add(findings: list[AuditFinding], rule_id: str, message: str, location: str) -> None:
    rule = RULE_INDEX[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule.rule_id,
            severity=rule.severity,
            category=rule.category,
            message=message,
            location=location,
            remediation=rule.remediation,
        )
    )


def _valid_cron(expr: str) -> bool:
    parts = expr.strip().split()
    if len(parts) != 5:
        return False
    ranges = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
    for part, (lo, hi) in zip(parts, ranges):
        if not CRON_FIELD_RE.match(part):
            return False
        base = part.split("/")[0]
        if base != "*":
            for seg in base.split(","):
                nums = [int(x) for x in seg.split("-")]
                if any(n < lo or n > hi for n in nums):
                    return False
                if len(nums) == 2 and nums[0] > nums[1]:
                    return False
        if "/" in part:
            step = int(part.split("/")[1])
            if step <= 0:
                return False
    return True


def audit_wrangler_config(config: dict[str, Any], *, target: str = "wrangler.toml") -> list[AuditFinding]:
    """Audit a parsed Cloudflare wrangler configuration dict against CFW001-CFW018."""
    findings: list[AuditFinding] = []
    if not isinstance(config, dict):
        raise TypeError("config must be a dict")

    # CFW001: compatibility_date
    compat_date = config.get("compatibility_date")
    if not isinstance(compat_date, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", compat_date):
        _add(findings, "CFW001", "compatibility_date is missing or not ISO YYYY-MM-DD", f"{target}:compatibility_date")
    else:
        try:
            dt = _dt.date.fromisoformat(compat_date)
            if dt < _dt.date(2025, 1, 1):
                _add(findings, "CFW001", f"compatibility_date '{compat_date}' is older than 2025-01-01", f"{target}:compatibility_date")
        except ValueError:
            _add(findings, "CFW001", f"compatibility_date '{compat_date}' is not a valid calendar date", f"{target}:compatibility_date")

    # CFW002: sensitive keys inside [vars] (root and env.*)
    def _scan_vars(vars_obj: Any, loc: str) -> None:
        if isinstance(vars_obj, dict):
            for k, v in vars_obj.items():
                if SENSITIVE_VAR_RE.search(str(k)):
                    _add(findings, "CFW002", f"Plaintext sensitive key '{k}' detected in vars", f"{loc}.{k}")
                elif isinstance(v, str) and (v.startswith("sk_") or v.startswith("ghp_") or v.startswith("AKIA")):
                    _add(findings, "CFW002", f"Credential-like value detected in vars['{k}']", f"{loc}.{k}")

    _scan_vars(config.get("vars"), f"{target}:vars")

    # CFW003: smart placement
    placement = config.get("placement")
    if not isinstance(placement, dict) or placement.get("mode") != "smart":
        _add(findings, "CFW003", "Smart Placement is not set to mode='smart'", f"{target}:placement")

    # CFW004: limits.cpu_ms
    limits = config.get("limits")
    cpu_ms = limits.get("cpu_ms") if isinstance(limits, dict) else None
    if not isinstance(cpu_ms, int) or isinstance(cpu_ms, bool) or cpu_ms <= 0 or cpu_ms > 30000:
        _add(findings, "CFW004", f"limits.cpu_ms missing or outside safe range (1..30000): {cpu_ms!r}", f"{target}:limits.cpu_ms")

    # CFW015: env.production isolation
    env_block = config.get("env")
    prod_env = env_block.get("production") if isinstance(env_block, dict) else None
    if not isinstance(prod_env, dict):
        _add(findings, "CFW015", "Missing [env.production] environment isolation block", f"{target}:env.production")
        effective_prod = config
        prod_loc = target
    else:
        _scan_vars(prod_env.get("vars"), f"{target}:env.production.vars")
        effective_prod = prod_env
        prod_loc = f"{target}:env.production"

    # CFW005: workers_dev in production
    workers_dev = effective_prod.get("workers_dev", config.get("workers_dev", True))
    if workers_dev is not False:
        _add(findings, "CFW005", "workers_dev must be explicitly false in production", f"{prod_loc}.workers_dev")

    # CFW006: observability
    obs = effective_prod.get("observability", config.get("observability"))
    if not isinstance(obs, dict) or obs.get("enabled") is not True:
        _add(findings, "CFW006", "Observability is disabled or missing", f"{prod_loc}.observability")
    else:
        rate = obs.get("head_sampling_rate", 1.0)
        if not isinstance(rate, (int, float)) or isinstance(rate, bool) or rate <= 0 or rate > 1.0:
            _add(findings, "CFW006", f"Invalid observability head_sampling_rate: {rate!r}", f"{prod_loc}.observability.head_sampling_rate")

    # CFW007 & CFW018: D1 databases
    d1_list = effective_prod.get("d1_databases", config.get("d1_databases", []))
    if isinstance(d1_list, list):
        for idx, db in enumerate(d1_list):
            if not isinstance(db, dict):
                continue
            db_id = str(db.get("database_id", ""))
            db_name = str(db.get("database_name", ""))
            if not UUID_RE.match(db_id):
                _add(findings, "CFW007", f"D1 binding '{db.get('binding')}' has non-UUID database_id", f"{prod_loc}.d1_databases[{idx}].database_id")
            if DEV_DB_RE.search(db_name):
                _add(findings, "CFW007", f"Production D1 database_name '{db_name}' looks like a non-prod/dev database", f"{prod_loc}.d1_databases[{idx}].database_name")
            if not db.get("migrations_dir"):
                _add(findings, "CFW018", f"D1 binding '{db.get('binding')}' lacks migrations_dir", f"{prod_loc}.d1_databases[{idx}].migrations_dir")

    # CFW008: R2 buckets
    r2_list = effective_prod.get("r2_buckets", config.get("r2_buckets", []))
    if isinstance(r2_list, list):
        for idx, b in enumerate(r2_list):
            if not isinstance(b, dict):
                continue
            pub_url = str(b.get("public_domain", ""))
            if b.get("public_access") is True or "r2.dev" in pub_url.lower():
                _add(findings, "CFW008", f"R2 bucket '{b.get('bucket_name')}' exposes public r2.dev or public_access=true", f"{prod_loc}.r2_buckets[{idx}]")

    # CFW009: Rate limiting
    ratelimits = effective_prod.get("unsafe", {}).get("bindings", []) if isinstance(effective_prod.get("unsafe"), dict) else []
    rl_explicit = effective_prod.get("ratelimits", config.get("ratelimits", []))
    all_rl = [x for x in (list(ratelimits) + list(rl_explicit if isinstance(rl_explicit, list) else [])) if isinstance(x, dict) and x.get("type", "ratelimit") == "ratelimit"]
    if not all_rl:
        _add(findings, "CFW009", "No edge Rate Limiting binding configured", f"{prod_loc}.ratelimits")
    else:
        for idx, rl in enumerate(all_rl):
            simple = rl.get("simple", rl)
            lim = simple.get("limit", 0)
            period = simple.get("period", 60)
            if not isinstance(lim, int) or lim <= 0 or (period > 0 and (lim * 60 / period) > 10000):
                _add(findings, "CFW009", f"Rate limiter limit={lim} over period={period}s exceeds 10,000 req/min ceiling", f"{prod_loc}.ratelimits[{idx}]")

    # CFW010: compatibility_flags
    c_flags = config.get("compatibility_flags", [])
    if isinstance(c_flags, list):
        for fl in c_flags:
            if str(fl).lower() in UNSAFE_COMPAT_FLAGS:
                _add(findings, "CFW010", f"Unsafe compatibility flag '{fl}' detected", f"{target}:compatibility_flags")

    # CFW011 & CFW012: Queues
    queues = effective_prod.get("queues", config.get("queues", {}))
    consumers = queues.get("consumers", []) if isinstance(queues, dict) else []
    if isinstance(consumers, list):
        for idx, cons in enumerate(consumers):
            if not isinstance(cons, dict):
                continue
            if not cons.get("dead_letter_queue"):
                _add(findings, "CFW011", f"Queue consumer '{cons.get('queue')}' missing dead_letter_queue", f"{prod_loc}.queues.consumers[{idx}]")
            mr = cons.get("max_retries")
            if not isinstance(mr, int) or isinstance(mr, bool) or mr < 1 or mr > 10:
                _add(findings, "CFW011", f"Queue consumer '{cons.get('queue')}' max_retries={mr!r} outside 1..10", f"{prod_loc}.queues.consumers[{idx}].max_retries")
            bs = cons.get("max_batch_size", 10)
            bt = cons.get("max_batch_timeout", 5)
            if not isinstance(bs, int) or bs < 1 or bs > 100:
                _add(findings, "CFW012", f"Queue consumer max_batch_size={bs!r} outside 1..100", f"{prod_loc}.queues.consumers[{idx}].max_batch_size")
            if not isinstance(bt, int) or bt < 1 or bt > 60:
                _add(findings, "CFW012", f"Queue consumer max_batch_timeout={bt!r} outside 1..60s", f"{prod_loc}.queues.consumers[{idx}].max_batch_timeout")

    # CFW013: Cron triggers
    triggers = effective_prod.get("triggers", config.get("triggers", {}))
    crons = triggers.get("crons", []) if isinstance(triggers, dict) else []
    if isinstance(crons, list):
        for idx, expr in enumerate(crons):
            if not isinstance(expr, str) or not _valid_cron(expr):
                _add(findings, "CFW013", f"Invalid cron trigger expression '{expr}'", f"{prod_loc}.triggers.crons[{idx}]")
            elif expr.strip() == "* * * * *":
                _add(findings, "CFW013", "Every-minute cron '* * * * *' risks D1 write contention; use >= 5-minute interval or Queues", f"{prod_loc}.triggers.crons[{idx}]")

    # CFW014: CORS policy
    cors = effective_prod.get("cors", config.get("cors"))
    if isinstance(cors, dict):
        origins = cors.get("allow_origins", [])
        allow_creds = bool(cors.get("allow_credentials", False))
        if allow_creds and ("*" in origins or origins == "*"):
            _add(findings, "CFW014", "Wildcard CORS origin '*' combined with allow_credentials=true", f"{prod_loc}.cors")

    # CFW016: Security headers
    sec_headers = effective_prod.get("security_headers", config.get("security_headers"))
    if not isinstance(sec_headers, dict):
        _add(findings, "CFW016", "Missing security_headers policy map", f"{prod_loc}.security_headers")
    else:
        lower_keys = {str(k).lower(): str(v) for k, v in sec_headers.items()}
        missing = [h for h in REQUIRED_SEC_HEADERS if not lower_keys.get(h)]
        if missing:
            _add(findings, "CFW016", f"Missing required security headers: {', '.join(missing)}", f"{prod_loc}.security_headers")

    # CFW017: KV consistency misuse
    kv_list = effective_prod.get("kv_namespaces", config.get("kv_namespaces", []))
    if isinstance(kv_list, list):
        for idx, kv in enumerate(kv_list):
            if not isinstance(kv, dict):
                continue
            purpose = str(kv.get("purpose", "")).lower()
            consistency = str(kv.get("consistency_mode", "")).lower()
            if consistency == "strong" or any(w in purpose for w in ("ledger", "billing", "balance", "lock", "atomic_counter")):
                _add(findings, "CFW017", f"KV namespace '{kv.get('binding')}' used for strong-consistency workload ('{purpose or consistency}')", f"{prod_loc}.kv_namespaces[{idx}]")

    return findings


def summarize_findings(findings: list[AuditFinding]) -> dict[str, Any]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    score = max(0, 100 - counts["CRITICAL"] * 25 - counts["HIGH"] * 12 - counts["MEDIUM"] * 5 - counts["LOW"] * 2)
    return {
        "total_findings": len(findings),
        "severity_counts": counts,
        "security_score": score,
        "gate_passed": counts["CRITICAL"] == 0 and counts["HIGH"] == 0,
    }


def export_sarif_210(findings: list[AuditFinding], *, tool_version: str = "2027.1.0") -> dict[str, Any]:
    """Export findings as OASIS SARIF 2.1.0 JSON structure."""
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    sarif_rules = [
        {
            "id": r.rule_id,
            "name": r.rule_id,
            "shortDescription": {"text": r.title},
            "help": {"text": r.remediation},
            "properties": {"severity": r.severity, "category": r.category},
        }
        for r in RULES
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": level_map.get(f.severity, "warning"),
            "message": {"text": f"{f.message} | Remediation: {f.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.location.split(":")[0]},
                    },
                    "logicalLocations": [{"fullyQualifiedName": f.location}],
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
                        "name": "LaabeCloudflareEdgeAuditor",
                        "version": tool_version,
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cloudflare Workers, D1 & R2 Edge Config Auditor (CFW001-CFW018)")
    parser.add_argument("--list-rules", action="store_true", help="Print all 18 audit rules as JSON")
    parser.add_argument("--config", type=str, help="Path to JSON-serialized wrangler config to audit")
    parser.add_argument("--sarif", action="store_true", help="Output OASIS SARIF 2.1.0 instead of summary JSON")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps([dataclasses.asdict(r) for r in RULES], indent=2))
        return 0
    if args.config:
        cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
        findings = audit_wrangler_config(cfg, target=args.config)
        if args.sarif:
            print(json.dumps(export_sarif_210(findings), indent=2))
        else:
            print(json.dumps({"summary": summarize_findings(findings), "findings": [f.to_dict() for f in findings]}, indent=2))
        return 0 if summarize_findings(findings)["gate_passed"] else 1
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
