#!/usr/bin/env python3
"""
Book257 Zero-Dependency Lab — Module 1:
Next.js App Router, Supabase & PostgreSQL RLS Multi-Tenant Static Security Auditor (NSR001-NSR018).

Zero external dependencies (Python 3.11+ stdlib only). Supports JSON and OASIS SARIF 2.1.0 export.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AuditRule:
    rule_id: str
    severity: str
    cwe: str
    title: str
    remediation: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    cwe: str
    line: int
    file: str
    message: str
    remediation: str


RULES: dict[str, AuditRule] = {
    "NSR001": AuditRule(
        "NSR001", "CRITICAL", "CWE-284",
        "Public schema table created without `ENABLE ROW LEVEL SECURITY`",
        "Run `ALTER TABLE public.<tbl> ENABLE ROW LEVEL SECURITY;` in the same migration that creates the table.",
    ),
    "NSR002": AuditRule(
        "NSR002", "HIGH", "CWE-284",
        "Multi-tenant table missing `FORCE ROW LEVEL SECURITY`",
        "Add `ALTER TABLE public.<tbl> FORCE ROW LEVEL SECURITY;` so table owners cannot accidentally bypass tenant isolation.",
    ),
    "NSR003": AuditRule(
        "NSR003", "CRITICAL", "CWE-285",
        "Over-permissive RLS policy `USING (true)` or `WITH CHECK (true)` on tenant table",
        "Replace unconditional `true` with explicit `(select auth.jwt() -> 'app_metadata' ->> 'tenant_id')::uuid = tenant_id` checks.",
    ),
    "NSR004": AuditRule(
        "NSR004", "CRITICAL", "CWE-290",
        "RLS policy authorizes via user-editable `user_metadata` instead of server-signed `app_metadata`",
        "Never trust `raw_user_meta_data` or `auth.jwt() -> 'user_metadata'`; store tenant/role claims strictly in `app_metadata`.",
    ),
    "NSR005": AuditRule(
        "NSR005", "CRITICAL", "CWE-426",
        "`SECURITY DEFINER` PostgreSQL function missing explicit `SET search_path = ''`",
        "Pin `SET search_path = ''` (or `pg_catalog, pg_temp`) and schema-qualify all objects inside every `SECURITY DEFINER` function.",
    ),
    "NSR006": AuditRule(
        "NSR006", "MEDIUM", "CWE-400",
        "Uncached `auth.uid()` / `auth.jwt()` inside RLS policy (causes per-row re-evaluation)",
        "Wrap `auth.uid()` and `auth.jwt()` in scalar subselects `(select auth.uid())` so PostgreSQL caches the InitPlan once per query.",
    ),
    "NSR007": AuditRule(
        "NSR007", "MEDIUM", "CWE-400",
        "Tenant table with `tenant_id` column missing composite B-Tree index on `tenant_id`",
        "Create `CREATE INDEX idx_<table>_tenant_id ON public.<table> (tenant_id, id);` to eliminate RLS sequential scans.",
    ),
    "NSR008": AuditRule(
        "NSR008", "HIGH", "CWE-284",
        "Broad `GRANT ALL` or write privilege granted to `anon` role in SQL migration",
        "Revoke unnecessary `anon` grants and restrict public access strictly through scoped authenticated RLS policies.",
    ),
    "NSR009": AuditRule(
        "NSR009", "HIGH", "CWE-362",
        "Session-scoped `set_config('app.tenant_id', ..., false)` unsafe under PgBouncer transaction pooling",
        "Always pass `is_local => true` (`SELECT set_config('app.tenant_id', $1, true)`) so tenant state resets automatically on COMMIT.",
    ),
    "NSR010": AuditRule(
        "NSR010", "HIGH", "CWE-284",
        "PostgreSQL `VIEW` defined without `security_invoker = true` (bypasses caller RLS)",
        "Define views with `CREATE VIEW ... WITH (security_invoker = true)` in PostgreSQL 15+ so underlying table RLS is enforced.",
    ),
    "NSR011": AuditRule(
        "NSR011", "CRITICAL", "CWE-798",
        "Supabase `service_role` key exposed via `NEXT_PUBLIC_` client environment variable",
        "Never prefix `SUPABASE_SERVICE_ROLE_KEY` with `NEXT_PUBLIC_`; keep service keys strictly inside isolated server-only workers.",
    ),
    "NSR012": AuditRule(
        "NSR012", "CRITICAL", "CWE-287",
        "Next.js server code trusts `supabase.auth.getSession()` instead of verified `getUser()`",
        "Call `await supabase.auth.getUser()` on the server (Route Handlers, RSC, Server Actions, Middleware) to validate the JWT signature.",
    ),
    "NSR013": AuditRule(
        "NSR013", "HIGH", "CWE-20",
        "Next.js `'use server'` action missing explicit authentication check or input schema validation",
        "Verify `auth.getUser()`, tenant membership, and Zod schema validation at the top of every `'use server'` exported action.",
    ),
    "NSR014": AuditRule(
        "NSR014", "HIGH", "CWE-524",
        "Next.js `unstable_cache` / `fetch` caching authenticated data without `tenantId` key scope",
        "Include `tenantId` in both cache key parts and cache tags, or use `cache: 'no-store'` for tenant-private payloads.",
    ),
    "NSR015": AuditRule(
        "NSR015", "HIGH", "CWE-284",
        "Client-supplied `tenantId` / `orgId` trusted directly from request body or headers",
        "Derive `tenant_id` exclusively from verified JWT `app_metadata` or server-side membership table lookups.",
    ),
    "NSR016": AuditRule(
        "NSR016", "HIGH", "CWE-284",
        "Supabase Storage policy or bucket upload lacks tenant-prefix folder confinement",
        "Enforce `(storage.foldername(name))[1] = (select auth.jwt() -> 'app_metadata' ->> 'tenant_id')` in storage.objects RLS.",
    ),
    "NSR017": AuditRule(
        "NSR017", "MEDIUM", "CWE-200",
        "Supabase Realtime channel created without `config: { private: true }` for tenant data",
        "Set `{ config: { private: true } }` on multi-tenant Realtime broadcast/presence channels and authorize via `realtime.messages` RLS.",
    ),
    "NSR018": AuditRule(
        "NSR018", "HIGH", "CWE-79",
        "Unsafe `dangerouslySetInnerHTML` or raw SQL string interpolation detected in Next.js code",
        "Avoid `dangerouslySetInnerHTML` with dynamic data and always use parameterized queries or Supabase query builders.",
    ),
}

SEVERITY_WEIGHTS = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 6, "LOW": 2}
SARIF_LEVELS = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def _line_of_offset(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def audit_sql_migration(sql: str, filename: str = "migration.sql") -> list[Finding]:
    findings: list[Finding] = []

    def add(rule_id: str, line_no: int, detail: str) -> None:
        r = RULES[rule_id]
        findings.append(
            Finding(r.rule_id, r.severity, r.cwe, line_no, filename, f"{r.title}: {detail}", r.remediation)
        )

    # Tables created in public (or unqualified) schema
    table_re = re.compile(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?\"?([A-Za-z_][A-Za-z0-9_]*)\"?\s*\((.*?)\)\s*;",
        re.IGNORECASE | re.DOTALL,
    )
    for m in table_re.finditer(sql):
        tbl = m.group(1)
        body = m.group(2)
        ln = _line_of_offset(sql, m.start())
        enable_re = re.compile(
            rf"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:public\.)?\"?{re.escape(tbl)}\"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY",
            re.IGNORECASE,
        )
        force_re = re.compile(
            rf"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:public\.)?\"?{re.escape(tbl)}\"?\s+FORCE\s+ROW\s+LEVEL\s+SECURITY",
            re.IGNORECASE,
        )
        if not enable_re.search(sql):
            add("NSR001", ln, f"table `{tbl}` has no `ENABLE ROW LEVEL SECURITY` statement.")
        if not force_re.search(sql):
            add("NSR002", ln, f"table `{tbl}` has no `FORCE ROW LEVEL SECURITY` statement.")
        if re.search(r"\btenant_id\b", body, re.IGNORECASE):
            idx_re = re.compile(
                rf"CREATE\s+(?:UNIQUE\s+)?INDEX\s+[^;]*\bON\s+(?:public\.)?\"?{re.escape(tbl)}\"?\s*(?:USING\s+\w+\s*)?\([^;]*\btenant_id\b",
                re.IGNORECASE,
            )
            if not idx_re.search(sql):
                add("NSR007", ln, f"multi-tenant table `{tbl}` defines `tenant_id` without a supporting index.")

    # Policies: NSR003, NSR004, NSR006, NSR016
    pol_re = re.compile(r"CREATE\s+POLICY\s+[^;]+;", re.IGNORECASE | re.DOTALL)
    for m in pol_re.finditer(sql):
        stmt = m.group(0)
        ln = _line_of_offset(sql, m.start())
        if re.search(r"\b(USING|WITH\s+CHECK)\s*\(\s*true\s*\)", stmt, re.IGNORECASE):
            add("NSR003", ln, "policy uses unconditional `(true)` predicate.")
        if re.search(r"user_metadata|raw_user_meta_data", stmt, re.IGNORECASE):
            add("NSR004", ln, "policy reads client-mutable `user_metadata`.")
        # Check for bare auth.uid() or auth.jwt() not wrapped inside `(select auth.uid())`
        for auth_m in re.finditer(r"auth\.(uid|jwt)\s*\(\s*\)", stmt, re.IGNORECASE):
            prefix = stmt[max(0, auth_m.start() - 20) : auth_m.start()]
            if not re.search(r"\(\s*select\s+$", prefix, re.IGNORECASE):
                add("NSR006", _line_of_offset(sql, m.start() + auth_m.start()), f"bare `{auth_m.group(0)}` not wrapped in `(select ...)`.")
        if re.search(r"\bON\s+storage\.objects\b", stmt, re.IGNORECASE):
            if not re.search(r"foldername|tenant_id", stmt, re.IGNORECASE):
                add("NSR016", ln, "storage.objects policy lacks `storage.foldername(name)` tenant prefix guard.")

    # NSR004 outside policies too
    for m in re.finditer(r"raw_user_meta_data", sql, re.IGNORECASE):
        ln = _line_of_offset(sql, m.start())
        if not any(f.rule_id == "NSR004" and f.line == ln for f in findings):
            add("NSR004", ln, "SQL references untrusted `raw_user_meta_data` for authorization.")

    # NSR005: SECURITY DEFINER without SET search_path
    fn_re = re.compile(r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+[^$]+\$\$.*?\$\$[^;]*;", re.IGNORECASE | re.DOTALL)
    for m in fn_re.finditer(sql):
        block = m.group(0)
        if re.search(r"SECURITY\s+DEFINER", block, re.IGNORECASE):
            if not re.search(r"SET\s+search_path\s*=\s*(''|\"\"|pg_catalog)", block, re.IGNORECASE):
                add("NSR005", _line_of_offset(sql, m.start()), "`SECURITY DEFINER` function lacks `SET search_path = ''`.")

    # NSR008: GRANT ALL ... TO anon
    for m in re.finditer(r"GRANT\s+(?:ALL|INSERT|UPDATE|DELETE|TRUNCATE)[^;]*\bTO\s+[^;]*\banon\b", sql, re.IGNORECASE):
        add("NSR008", _line_of_offset(sql, m.start()), "grants excessive write/ALL privileges to `anon` role.")

    # NSR009: set_config(..., false)
    for m in re.finditer(r"set_config\s*\(\s*'app\.[^']+'\s*,[^,]+,\s*false\s*\)", sql, re.IGNORECASE):
        add("NSR009", _line_of_offset(sql, m.start()), "uses session-scoped `set_config(..., false)` unsafe with PgBouncer.")

    # NSR010: CREATE VIEW without security_invoker = true
    for m in re.finditer(r"CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+[^;]+;", sql, re.IGNORECASE | re.DOTALL):
        if not re.search(r"security_invoker\s*=\s*true", m.group(0), re.IGNORECASE):
            add("NSR010", _line_of_offset(sql, m.start()), "view created without `WITH (security_invoker = true)`.")

    findings.sort(key=lambda f: (f.line, f.rule_id))
    return findings


def audit_nextjs_typescript(code: str, filename: str = "action.ts") -> list[Finding]:
    findings: list[Finding] = []
    lines = code.splitlines()

    def add(rule_id: str, line_no: int, detail: str) -> None:
        r = RULES[rule_id]
        findings.append(
            Finding(r.rule_id, r.severity, r.cwe, line_no, filename, f"{r.title}: {detail}", r.remediation)
        )

    is_server_action_file = bool(re.search(r"""^\s*['"]use server['"]""", code, re.MULTILINE))
    if is_server_action_file:
        has_get_user = bool(re.search(r"\bauth\.getUser\s*\(", code))
        has_zod = bool(re.search(r"\.(safeParse|parse)\s*\(", code))
        if not has_get_user or not has_zod:
            missing = []
            if not has_get_user:
                missing.append("auth.getUser()")
            if not has_zod:
                missing.append("schema parse/safeParse")
            add("NSR013", 1, f"'use server' module missing {' and '.join(missing)}.")

    for idx, raw in enumerate(lines, 1):
        # NSR011: NEXT_PUBLIC service role key
        if re.search(r"NEXT_PUBLIC_[A-Z0-9_]*SERVICE_ROLE", raw):
            add("NSR011", idx, "exposes Supabase service role secret via `NEXT_PUBLIC_` prefix.")

        # NSR012: getSession() on server
        if re.search(r"\bauth\.getSession\s*\(", raw):
            add("NSR012", idx, "calls `auth.getSession()` instead of cryptographically verified `auth.getUser()`.")

        # NSR004 in TS: reading user.user_metadata for tenant/role
        if re.search(r"user_metadata\??\.(role|tenant_id|org_id|is_admin)", raw):
            add("NSR004", idx, "reads authorization claim from client-editable `user_metadata`.")

        # NSR014: unstable_cache without tenantId
        if re.search(r"\bunstable_cache\s*\(", raw):
            window = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 6)])
            if not re.search(r"tenant[_A-Za-z]*Id|org[_A-Za-z]*Id|tenant_id", window):
                add("NSR014", idx, "`unstable_cache` key/tags do not scope by `tenantId`.")

        # NSR015: trusting client-supplied tenant header/body directly in query
        if re.search(r"(headers\(\)\.get\(['\"]x-(tenant|org)-id['\"]\)|req\.body\.(tenantId|orgId)|formData\.get\(['\"](tenantId|orgId)['\"]\))", raw, re.IGNORECASE):
            add("NSR015", idx, "reads tenant identifier directly from untrusted client header/body.")

        # NSR017: Realtime channel without private: true
        if re.search(r"\.channel\s*\(", raw):
            window = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 4)])
            if not re.search(r"private\s*:\s*true", window):
                add("NSR017", idx, "Supabase Realtime `.channel(...)` missing `{ config: { private: true } }`.")

        # NSR018: dangerouslySetInnerHTML or template-interpolated SQL
        if "dangerouslySetInnerHTML" in raw or re.search(r"SELECT\s+[^`]*\$\{", raw, re.IGNORECASE):
            add("NSR018", idx, "unsafe HTML sink or template-interpolated SQL query.")

    findings.sort(key=lambda f: (f.line, f.rule_id))
    return findings


def compute_blast_radius(findings: list[Finding]) -> dict[str, Any]:
    score = sum(SEVERITY_WEIGHTS.get(f.severity, 1) for f in findings)
    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    if counts["CRITICAL"] > 0 or score >= 60:
        grade = "F"
    elif counts["HIGH"] > 0 or score >= 30:
        grade = "D"
    elif counts["MEDIUM"] > 0 or score >= 12:
        grade = "C"
    elif score > 0:
        grade = "B"
    else:
        grade = "A"
    return {"risk_score": score, "grade": grade, "counts": counts, "total_findings": len(findings)}


def to_sarif(findings: list[Finding], tool_version: str = "2.9.0") -> dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-nextjs-supabase-rls-auditor",
                        "version": tool_version,
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": [
                            {
                                "id": r.rule_id,
                                "name": r.rule_id,
                                "shortDescription": {"text": r.title},
                                "fullDescription": {"text": r.remediation},
                                "properties": {"cwe": r.cwe, "severity": r.severity},
                            }
                            for r in RULES.values()
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": SARIF_LEVELS.get(f.severity, "warning"),
                        "message": {"text": f.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {"startLine": max(1, f.line)},
                                }
                            }
                        ],
                        "properties": {"cwe": f.cwe, "severity": f.severity, "remediation": f.remediation},
                    }
                    for f in findings
                ],
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Next.js & Supabase RLS Auditor (NSR001-NSR018)")
    parser.add_argument("files", nargs="*", help="SQL or TypeScript/TSX files to audit")
    parser.add_argument("--list-rules", action="store_true", help="Print all 18 audit rules")
    parser.add_argument("--sarif", action="store_true", help="Output OASIS SARIF 2.1.0 JSON")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"], default="HIGH")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps([asdict(r) for r in RULES.values()], indent=2))
        return 0

    all_findings: list[Finding] = []
    for fp in args.files:
        p = Path(fp)
        txt = p.read_text(encoding="utf-8")
        if p.suffix.lower() == ".sql":
            all_findings.extend(audit_sql_migration(txt, p.name))
        else:
            all_findings.extend(audit_nextjs_typescript(txt, p.name))

    if args.sarif:
        print(json.dumps(to_sarif(all_findings), indent=2))
    else:
        print(json.dumps({"summary": compute_blast_radius(all_findings), "findings": [asdict(f) for f in all_findings]}, indent=2))

    order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 99}
    if any(order.get(f.severity, 0) >= order[args.fail_on] for f in all_findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
