#!/usr/bin/env python3
"""
Pillar II: Supabase PostgreSQL RLS, JWT Claims, Edge Function & Storage Auditor
===============================================================================
Zero-dependency Python 3.11+ deterministic static auditor for Supabase SQL
migrations, PostgREST views, PL/pgSQL RPCs, Storage buckets, Realtime channels,
supabase/config.toml, and frontend client bundles.

Aligned with:
  - LS-135: Supabase PostgreSQL RLS & Firebase Firestore/Storage Multi-Tenant Security Guard Pro
  - tool_295: AutoFactory Supabase PostgreSQL RLS & Firebase Rules Multi-Tenant Isolation Auditor

Rules Covered: SUP-001 .. SUP-015 (15 deterministic OASIS SARIF 2.1.0 rules)
Runtime Contract: Pure Python 3 standard library only, zero bytecode (.pyc = 0).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from stripe_pci_webhook_auditor import Finding, RuleSpec, SEVERITY_ORDER

# ---------------------------------------------------------------------------
# Pillar II Rule Catalog (SUP-001 .. SUP-015)
# ---------------------------------------------------------------------------

SUPABASE_RULES: Dict[str, RuleSpec] = {
    "SUP-001": RuleSpec(
        rule_id="SUP-001",
        pillar="supabase",
        severity="CRITICAL",
        title="Exposed Public Schema Table Missing ENABLE ROW LEVEL SECURITY",
        description=(
            "A table created in the PostgREST-exposed public schema does not invoke "
            "ALTER TABLE ... ENABLE ROW LEVEL SECURITY, exposing every row to PostgREST "
            "API callers holding the public anon or authenticated key."
        ),
        remediation=(
            "Immediately add ALTER TABLE public.<table> ENABLE ROW LEVEL SECURITY; "
            "and attach least-privilege tenant-scoped policies before exposing the table."
        ),
        cwe="CWE-284",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1 / Req 7.2.2",
            "OWASP-API": "API1:2023 / API5:2023",
            "SOC2": "CC6.1 / CC6.3",
            "GDPR": "Art. 25 / Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-002": RuleSpec(
        rule_id="SUP-002",
        pillar="supabase",
        severity="HIGH",
        title="Multi-Tenant / Billing Table Missing FORCE ROW LEVEL SECURITY",
        description=(
            "Sensitive multi-tenant or billing table enables RLS but omits FORCE ROW LEVEL "
            "SECURITY, permitting table owners or privileged migration/worker roles to "
            "silently bypass row isolation."
        ),
        remediation=(
            "Add ALTER TABLE public.<table> FORCE ROW LEVEL SECURITY; so even table-owner "
            "sessions enforce tenant isolation unless explicitly granted BYPASSRLS."
        ),
        cwe="CWE-269",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.2",
            "OWASP-API": "API1:2023",
            "SOC2": "CC6.1 / CC6.3",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-003": RuleSpec(
        rule_id="SUP-003",
        pillar="supabase",
        severity="CRITICAL",
        title="Overly Permissive RLS Policy Using USING (true) or WITH CHECK (true)",
        description=(
            "A PostgreSQL RLS policy defines USING (true) or WITH CHECK (true), "
            "effectively neutralizing row-level access control for SELECT, INSERT, UPDATE, "
            "DELETE, or ALL operations."
        ),
        remediation=(
            "Replace USING (true) / WITH CHECK (true) with explicit tenant ownership "
            "predicates bound to auth.uid() and server-signed app_metadata or a normalized "
            "tenant_memberships table."
        ),
        cwe="CWE-863",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1",
            "OWASP-API": "API1:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-004": RuleSpec(
        rule_id="SUP-004",
        pillar="supabase",
        severity="CRITICAL",
        title="RLS Policy Trusts Attacker-Mutable user_metadata / raw_user_meta_data",
        description=(
            "An RLS policy or SQL function reads auth.jwt() -> 'user_metadata' or "
            "raw_user_meta_data for role, admin, or tenant_id authorization. Any authenticated "
            "user can freely modify their own user_metadata via supabase.auth.updateUser()."
        ),
        remediation=(
            "Never authorize using user_metadata. Read server-controlled auth.jwt() -> "
            "'app_metadata' claims (written only by service_role/custom access token hooks) "
            "or join against a protected tenant_memberships table."
        ),
        cwe="CWE-290",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.2 / Req 8.2",
            "OWASP-API": "API2:2023 / API5:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-005": RuleSpec(
        rule_id="SUP-005",
        pillar="supabase",
        severity="CRITICAL",
        title="SECURITY DEFINER Function Missing Explicit SET search_path = ''",
        description=(
            "A PostgreSQL SECURITY DEFINER function does not pin SET search_path = '' "
            "(or pg_catalog, pg_temp), exposing privileged execution to search_path "
            "object-shadowing privilege escalation."
        ),
        remediation=(
            "Add SET search_path = '' to every SECURITY DEFINER function and fully schema-qualify "
            "all table and function references (e.g., public.tenant_memberships)."
        ),
        cwe="CWE-426",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4 / Req 7.2.2",
            "OWASP-API": "API5:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-006": RuleSpec(
        rule_id="SUP-006",
        pillar="supabase",
        severity="HIGH",
        title="Excessive Privileges Granted to anon or PUBLIC PostgreSQL Role",
        description=(
            "SQL grants INSERT, UPDATE, DELETE, TRUNCATE, ALL PRIVILEGES, or sensitive "
            "billing/PII SELECT rights to the unauthenticated anon or PUBLIC role."
        ),
        remediation=(
            "Revoke ALL privileges on private/tenant tables from anon and PUBLIC "
            "(REVOKE ALL ON public.<table> FROM anon, PUBLIC;) and grant least-privilege "
            "access solely to authenticated backed by strict RLS."
        ),
        cwe="CWE-276",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1",
            "OWASP-API": "API5:2023",
            "SOC2": "CC6.1 / CC6.3",
            "GDPR": "Art. 25 / Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-007": RuleSpec(
        rule_id="SUP-007",
        pillar="supabase",
        severity="CRITICAL",
        title="SUPABASE_SERVICE_ROLE_KEY or service_role JWT Exposed in Client/Frontend Code",
        description=(
            "A Supabase service_role key (which bypasses PostgreSQL RLS completely) is exposed "
            "via NEXT_PUBLIC_, VITE_, REACT_APP_, EXPO_PUBLIC_ env vars, client-side createClient(), "
            "or a hardcoded JWT carrying role='service_role'."
        ),
        remediation=(
            "Keep SUPABASE_SERVICE_ROLE_KEY strictly on server-only runtimes (Edge Functions, "
            "API routes, backend workers), rotate the leaked key immediately, and use the "
            "anon/publishable key in browsers."
        ),
        cwe="CWE-798",
        compliance={
            "PCI-DSS-4.0": "Req 3.5.1 / Req 8.6.2",
            "OWASP-API": "API2:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-008": RuleSpec(
        rule_id="SUP-008",
        pillar="supabase",
        severity="HIGH",
        title="UPDATE RLS Policy Missing Explicit WITH CHECK Clause (Cross-Tenant Reassignment)",
        description=(
            "A CREATE POLICY ... FOR UPDATE statement supplies a USING (...) filter without "
            "a WITH CHECK (...) clause (or permits mutable tenant_id), risking cross-tenant "
            "row hijacking or unauthorized field mutation."
        ),
        remediation=(
            "Always specify both USING (...) and WITH CHECK (...) on FOR UPDATE policies and "
            "enforce immutable tenant_id / owner_id ownership invariants."
        ),
        cwe="CWE-639",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1",
            "OWASP-API": "API1:2023 / API3:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-009": RuleSpec(
        rule_id="SUP-009",
        pillar="supabase",
        severity="HIGH",
        title="Unprotected Supabase Storage Bucket (public=true) or Missing Folder Prefix Ownership",
        description=(
            "A sensitive storage.buckets entry (invoices, pii, exports, documents, receipts) "
            "is configured with public = true, or a storage.objects policy lacks path-prefix "
            "ownership enforcement (storage.foldername(name)[1])."
        ),
        remediation=(
            "Set public = false on private buckets, use short-lived signed URLs, and enforce "
            "bucket_id + (storage.foldername(name))[1] = auth.jwt() -> 'app_metadata' ->> 'tenant_id'."
        ),
        cwe="CWE-284",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1",
            "OWASP-API": "API1:2023",
            "SOC2": "CC6.1 / CC6.7",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-010": RuleSpec(
        rule_id="SUP-010",
        pillar="supabase",
        severity="CRITICAL",
        title="Public PostgreSQL View Missing security_invoker = true (Silent RLS Bypass)",
        description=(
            "A CREATE VIEW in the public schema omits WITH (security_invoker = true). In "
            "PostgreSQL, default views execute with view-owner privileges (security definer), "
            "silently bypassing Row-Level Security on underlying tables."
        ),
        remediation=(
            "Recreate every PostgREST-exposed view using CREATE OR REPLACE VIEW ... "
            "WITH (security_invoker = true) AS ... (PostgreSQL 15+) or move internal views "
            "into a non-exposed private schema."
        ),
        cwe="CWE-284",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1 / Req 7.2.2",
            "OWASP-API": "API1:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-011": RuleSpec(
        rule_id="SUP-011",
        pillar="supabase",
        severity="HIGH",
        title="RLS Policy Targets TO public or Omits auth.uid() IS NOT NULL Guard",
        description=(
            "An RLS policy omits TO authenticated (defaulting to TO public including anon) "
            "or fails to require auth.uid() IS NOT NULL, risking NULL-comparison traps or "
            "unintended anonymous evaluation."
        ),
        remediation=(
            "Explicitly scope policies with TO authenticated and guard expressions with "
            "(select auth.uid()) IS NOT NULL."
        ),
        cwe="CWE-287",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1 / Req 8.2",
            "OWASP-API": "API2:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-012": RuleSpec(
        rule_id="SUP-012",
        pillar="supabase",
        severity="MEDIUM",
        title="Unrestricted Supabase Realtime Publication or Broadcast/Presence Channel",
        description=(
            "Sensitive billing/tenant tables are added to supabase_realtime publication "
            "without RLS/private-channel controls, or Realtime client subscribes to public "
            "broadcast channels without config: { private: true }."
        ),
        remediation=(
            "Use private Realtime channels (config: { private: true }) backed by RLS policies "
            "on realtime.messages and restrict supabase_realtime publication to safe tables."
        ),
        cwe="CWE-200",
        compliance={
            "PCI-DSS-4.0": "Req 7.2.1",
            "OWASP-API": "API1:2023 / API3:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-013": RuleSpec(
        rule_id="SUP-013",
        pillar="supabase",
        severity="MEDIUM",
        title="PostgREST Over-Exposure, Excessive max_rows, or Edge Function verify_jwt = false",
        description=(
            "supabase/config.toml exposes internal schemas (auth/storage/pg_catalog), sets "
            "PostgREST max_rows > 1000 (enabling bulk scraping), or disables verify_jwt = false "
            "on non-webhook Edge Functions."
        ),
        remediation=(
            "Keep PostgREST schemas strictly scoped, cap max_rows <= 1000, and enforce "
            "verify_jwt = true on all authenticated Edge Functions (only webhook endpoints "
            "with HMAC signature verification may set verify_jwt = false)."
        ),
        cwe="CWE-770",
        compliance={
            "PCI-DSS-4.0": "Req 6.4.1 / Req 7.2.1",
            "OWASP-API": "API4:2023 / API8:2023",
            "SOC2": "CC6.6",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-014": RuleSpec(
        rule_id="SUP-014",
        pillar="supabase",
        severity="HIGH",
        title="Dynamic SQL Injection in PL/pgSQL RPC (EXECUTE Concatenation) or Edge Function",
        description=(
            "A PostgreSQL RPC function builds dynamic SQL via EXECUTE '...' || user_input "
            "without format(%I/%L) or USING bind parameters, or an Edge Function interpolates "
            "untrusted inputs directly into raw SQL."
        ),
        remediation=(
            "Use static parameterized SQL or PL/pgSQL EXECUTE format(..., %I) USING param "
            "with strict identifier allowlists."
        ),
        cwe="CWE-89",
        compliance={
            "PCI-DSS-4.0": "Req 6.2.4",
            "OWASP-API": "API8:2023",
            "SOC2": "CC6.1 / CC7.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
    "SUP-015": RuleSpec(
        rule_id="SUP-015",
        pillar="supabase",
        severity="MEDIUM",
        title="Weak Supabase GoTrue Auth Configuration (Unconfirmed Email, Weak Password, Open Redirect)",
        description=(
            "supabase/config.toml weakens authentication posture via enable_confirmations = false, "
            "minimum_password_length < 12, or wildcard/plaintext additional_redirect_urls."
        ),
        remediation=(
            "Require email confirmation (enable_confirmations = true), minimum_password_length >= 12, "
            "and exact HTTPS additional_redirect_urls."
        ),
        cwe="CWE-287",
        compliance={
            "PCI-DSS-4.0": "Req 8.3.6",
            "OWASP-API": "API2:2023",
            "SOC2": "CC6.1",
            "GDPR": "Art. 32",
        },
        product="LS-135 / tool_295",
    ),
}

# ---------------------------------------------------------------------------
# Helpers & Regex Definitions
# ---------------------------------------------------------------------------

SUPPORTED_SUPABASE_EXTENSIONS = {
    ".sql",
    ".toml",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".env",
    ".json",
    ".yaml",
    ".yml",
}

SENSITIVE_TABLE_KEYWORDS = (
    "tenant",
    "org",
    "organization",
    "account",
    "billing",
    "invoice",
    "payment",
    "subscription",
    "customer",
    "user",
    "profile",
    "order",
    "credit",
    "wallet",
    "secret",
    "audit",
    "stripe",
)

SENSITIVE_BUCKET_KEYWORDS = (
    "invoice",
    "receipt",
    "pii",
    "private",
    "export",
    "document",
    "kyc",
    "tax",
    "billing",
    "statement",
    "contract",
    "secret",
)

JWT_TOKEN_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")


def _make_sup_finding(rule_id: str, file_path: str, line: int, message: str, snippet: str = "") -> Finding:
    spec = SUPABASE_RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=spec.severity,
        file_path=file_path,
        line=max(1, line),
        message=message,
        snippet=snippet.strip()[:180],
        pillar="supabase",
        cwe=spec.cwe,
        remediation=spec.remediation,
    )


def _line_no(content: str, offset: int) -> int:
    return content.count("\n", 0, offset) + 1


def _get_line(lines: List[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1]
    return ""


def _strip_sql_comments(sql: str) -> str:
    """Replace SQL comments with spaces of identical newline count to preserve line numbers."""
    def _preserve_newlines(match: re.Match[str]) -> str:
        text = match.group(0)
        return "".join("\n" if c == "\n" else " " for c in text)

    no_block = re.sub(r"/\*[\s\S]*?\*/", _preserve_newlines, sql)
    no_line = re.sub(r"--[^\n]*", _preserve_newlines, no_block)
    return no_line


def _normalize_table_name(raw_name: str) -> Tuple[str, str]:
    """Return (schema, table) lowercased with quotes stripped."""
    cleaned = raw_name.replace('"', "").strip().lower()
    if "." in cleaned:
        schema, table = cleaned.split(".", 1)
        return schema.strip(), table.strip()
    return "public", cleaned


def _decode_jwt_role(token: str) -> Optional[str]:
    """Safely decode JWT payload without verification to detect hardcoded service_role tokens."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    payload_b64 = parts[1]
    padding = "=" * ((4 - len(payload_b64) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload_b64 + padding).decode("utf-8", errors="ignore")
        obj = json.loads(decoded)
        role = obj.get("role")
        return str(role) if role is not None else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# SQL Migration & RLS Policy Auditor
# ---------------------------------------------------------------------------


def _audit_sql_content(content: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    lines = content.splitlines()
    clean = _strip_sql_comments(content)

    # 1. Track CREATE TABLE, ENABLE RLS, and FORCE RLS (SUP-001, SUP-002)
    created_tables: Dict[Tuple[str, str], int] = {}
    for m in re.finditer(
        r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:\"[^\"]+\"|[A-Za-z_][A-Za-z0-9_]*)(?:\s*\.\s*(?:\"[^\"]+\"|[A-Za-z_][A-Za-z0-9_]*))?)",
        clean,
        re.IGNORECASE,
    ):
        schema, table = _normalize_table_name(re.sub(r"\s+", "", m.group(1)))
        created_tables[(schema, table)] = _line_no(clean, m.start())

    enabled_rls: Set[Tuple[str, str]] = set()
    for m in re.finditer(
        r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?((?:\"[^\"]+\"|[A-Za-z_][A-Za-z0-9_]*)(?:\s*\.\s*(?:\"[^\"]+\"|[A-Za-z_][A-Za-z0-9_]*))?)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b",
        clean,
        re.IGNORECASE,
    ):
        enabled_rls.add(_normalize_table_name(re.sub(r"\s+", "", m.group(1))))

    forced_rls: Set[Tuple[str, str]] = set()
    for m in re.finditer(
        r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?((?:\"[^\"]+\"|[A-Za-z_][A-Za-z0-9_]*)(?:\s*\.\s*(?:\"[^\"]+\"|[A-Za-z_][A-Za-z0-9_]*))?)\s+FORCE\s+ROW\s+LEVEL\s+SECURITY\b",
        clean,
        re.IGNORECASE,
    ):
        forced_rls.add(_normalize_table_name(re.sub(r"\s+", "", m.group(1))))

    for (schema, table), ln in created_tables.items():
        if schema == "public":
            if (schema, table) not in enabled_rls:
                findings.append(
                    _make_sup_finding(
                        "SUP-001",
                        file_path,
                        ln,
                        f"Public schema table '{schema}.{table}' lacks ALTER TABLE ... ENABLE ROW LEVEL SECURITY.",
                        _get_line(lines, ln),
                    )
                )
            elif any(kw in table for kw in SENSITIVE_TABLE_KEYWORDS) and (schema, table) not in forced_rls:
                findings.append(
                    _make_sup_finding(
                        "SUP-002",
                        file_path,
                        ln,
                        f"Sensitive table '{schema}.{table}' enables RLS but omits FORCE ROW LEVEL SECURITY.",
                        _get_line(lines, ln),
                    )
                )

    # 2. Parse CREATE POLICY statements (SUP-003, SUP-004, SUP-008, SUP-009, SUP-011)
    for m in re.finditer(r"\bCREATE\s+POLICY\b[\s\S]*?;", clean, re.IGNORECASE):
        stmt = m.group(0)
        ln = _line_no(clean, m.start())
        stmt_lower = stmt.lower()

        # SUP-003: USING (true) or WITH CHECK (true)
        if re.search(r"\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)", stmt, re.IGNORECASE):
            findings.append(
                _make_sup_finding(
                    "SUP-003",
                    file_path,
                    ln,
                    "RLS policy uses permissive USING (true) or WITH CHECK (true), bypassing row-level isolation.",
                    _get_line(lines, ln),
                )
            )

        # SUP-004: Trusting mutable user_metadata / raw_user_meta_data
        if re.search(r"(?:user_metadata|raw_user_meta_data)", stmt, re.IGNORECASE):
            findings.append(
                _make_sup_finding(
                    "SUP-004",
                    file_path,
                    ln,
                    "RLS policy authorizes using attacker-mutable user_metadata/raw_user_meta_data instead of app_metadata.",
                    _get_line(lines, ln),
                )
            )

        # SUP-008: FOR UPDATE policy without explicit WITH CHECK
        if re.search(r"\bFOR\s+UPDATE\b", stmt, re.IGNORECASE) and not re.search(
            r"\bWITH\s+CHECK\b", stmt, re.IGNORECASE
        ):
            findings.append(
                _make_sup_finding(
                    "SUP-008",
                    file_path,
                    ln,
                    "FOR UPDATE RLS policy defines USING without WITH CHECK, allowing cross-tenant tenant_id reassignment.",
                    _get_line(lines, ln),
                )
            )

        # SUP-009: storage.objects policy missing foldername/name prefix check
        if re.search(r"\bON\s+(?:\"storage\"|storage)\.(?:\"objects\"|objects)\b", stmt, re.IGNORECASE):
            if not re.search(r"(?:storage\.foldername|name\s+LIKE|split_part\s*\(\s*name|owner\s*=\s*auth\.uid)", stmt, re.IGNORECASE):
                findings.append(
                    _make_sup_finding(
                        "SUP-009",
                        file_path,
                        ln,
                        "storage.objects RLS policy omits path-prefix ownership check (e.g., storage.foldername(name)[1]).",
                        _get_line(lines, ln),
                    )
                )

        # SUP-011: TO public or omitted TO authenticated without auth.uid() IS NOT NULL
        targets_public = bool(re.search(r"\bTO\s+public\b", stmt, re.IGNORECASE))
        targets_authenticated = bool(re.search(r"\bTO\s+authenticated\b", stmt, re.IGNORECASE))
        targets_service = bool(re.search(r"\bTO\s+service_role\b", stmt, re.IGNORECASE))
        has_uid_not_null = bool(re.search(r"auth\.uid\(\)\s+is\s+not\s+null", stmt_lower))
        if (targets_public or (not targets_authenticated and not targets_service)) and not has_uid_not_null:
            if not re.search(r"\bON\s+(?:\"storage\"|storage)\.", stmt, re.IGNORECASE):
                findings.append(
                    _make_sup_finding(
                        "SUP-011",
                        file_path,
                        ln,
                        "RLS policy applies to TO public (including anon) without TO authenticated or auth.uid() IS NOT NULL.",
                        _get_line(lines, ln),
                    )
                )

    # 3. Standalone user_metadata references inside SQL functions/triggers (SUP-004)
    for m in re.finditer(r"auth\.jwt\(\)\s*->>?\s*['\"]user_metadata['\"]|raw_user_meta_data", clean, re.IGNORECASE):
        ln = _line_no(clean, m.start())
        if not any(f.rule_id == "SUP-004" and abs(f.line - ln) <= 6 for f in findings):
            findings.append(
                _make_sup_finding(
                    "SUP-004",
                    file_path,
                    ln,
                    "SQL references attacker-mutable user_metadata / raw_user_meta_data for authorization.",
                    _get_line(lines, ln),
                )
            )

    # 4. SECURITY DEFINER functions missing SET search_path = '' (SUP-005) and dynamic EXECUTE SQLi (SUP-014)
    for m in re.finditer(
        r"\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\b[\s\S]*?(?:\$\$[\s\S]*?\$\$|\$[A-Za-z_][A-Za-z0-9_]*\$[\s\S]*?\$[A-Za-z_][A-Za-z0-9_]*\$)[\s\S]*?;",
        clean,
        re.IGNORECASE,
    ):
        fn_block = m.group(0)
        ln = _line_no(clean, m.start())
        if re.search(r"\bSECURITY\s+DEFINER\b", fn_block, re.IGNORECASE):
            has_safe_search_path = bool(
                re.search(
                    r"\bSET\s+search_path\s*(?:=|TO)\s*(?:''|\"\"|pg_catalog(?:\s*,\s*pg_temp)?)(?=\s|;|$)",
                    fn_block,
                    re.IGNORECASE,
                )
            )
            if not has_safe_search_path:
                findings.append(
                    _make_sup_finding(
                        "SUP-005",
                        file_path,
                        ln,
                        "SECURITY DEFINER function lacks SET search_path = '' (or pg_catalog, pg_temp), risking search_path hijacking.",
                        _get_line(lines, ln),
                    )
                )
        # SUP-014: EXECUTE '...' || param dynamic SQL concatenation
        m_exec = re.search(r"\bEXECUTE\s+[^\n;]*(?:\|\||concat\s*\()", fn_block, re.IGNORECASE)
        if m_exec and not re.search(r"\bformat\s*\(", m_exec.group(0), re.IGNORECASE):
            exec_ln = ln + fn_block[: m_exec.start()].count("\n")
            findings.append(
                _make_sup_finding(
                    "SUP-014",
                    file_path,
                    exec_ln,
                    "PL/pgSQL function executes dynamically concatenated SQL (EXECUTE ... || ...) without format(%I/%L)/USING.",
                    _get_line(lines, exec_ln),
                )
            )

    # 5. Over-privileged GRANT to anon or PUBLIC (SUP-006)
    for m in re.finditer(
        r"\bGRANT\s+([^;\n]+?)\s+ON\s+([^;\n]+?)\s+TO\s+([^;\n]+);",
        clean,
        re.IGNORECASE,
    ):
        privs = m.group(1).upper()
        target_obj = m.group(2).lower()
        grantees = m.group(3).lower()
        ln = _line_no(clean, m.start())
        if re.search(r"\b(anon|public)\b", grantees):
            has_write_or_all = bool(re.search(r"\b(ALL|INSERT|UPDATE|DELETE|TRUNCATE)\b", privs))
            sensitive_select = "SELECT" in privs and any(kw in target_obj for kw in SENSITIVE_TABLE_KEYWORDS)
            if has_write_or_all or sensitive_select:
                findings.append(
                    _make_sup_finding(
                        "SUP-006",
                        file_path,
                        ln,
                        f"Excessive privilege ({m.group(1).strip()}) granted on {m.group(2).strip()} to anon/PUBLIC.",
                        _get_line(lines, ln),
                    )
                )

    # 6. Public storage.buckets creation with public = true for sensitive buckets (SUP-009)
    for m in re.finditer(r"\bINSERT\s+INTO\s+storage\.buckets\b[\s\S]*?;", clean, re.IGNORECASE):
        stmt = m.group(0)
        ln = _line_no(clean, m.start())
        if re.search(r"\btrue\b", stmt, re.IGNORECASE) and any(
            kw in stmt.lower() for kw in SENSITIVE_BUCKET_KEYWORDS
        ):
            findings.append(
                _make_sup_finding(
                    "SUP-009",
                    file_path,
                    ln,
                    "Sensitive Supabase Storage bucket configured with public = true; private PII/billing buckets must be private.",
                    _get_line(lines, ln),
                )
            )

    # 7. Public schema CREATE VIEW missing security_invoker = true (SUP-010)
    for m in re.finditer(
        r"\bCREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+((?:\"[^\"]+\"|[A-Za-z_][A-Za-z0-9_]*)(?:\s*\.\s*(?:\"[^\"]+\"|[A-Za-z_][A-Za-z0-9_]*))?)([\s\S]*?)\bAS\b",
        clean,
        re.IGNORECASE,
    ):
        schema, view_name = _normalize_table_name(re.sub(r"\s+", "", m.group(1)))
        view_opts = m.group(2)
        ln = _line_no(clean, m.start())
        if schema == "public" and not re.search(r"security_invoker\s*=\s*(?:true|on|1)", view_opts, re.IGNORECASE):
            findings.append(
                _make_sup_finding(
                    "SUP-010",
                    file_path,
                    ln,
                    f"Public view '{schema}.{view_name}' omits WITH (security_invoker = true), silently bypassing table RLS.",
                    _get_line(lines, ln),
                )
            )

    # 8. Realtime publication exposure of sensitive tables (SUP-012)
    for m in re.finditer(
        r"\bALTER\s+PUBLICATION\s+supabase_realtime\s+ADD\s+TABLE\s+([^;]+);",
        clean,
        re.IGNORECASE,
    ):
        tables_str = m.group(1).lower()
        ln = _line_no(clean, m.start())
        if any(kw in tables_str for kw in SENSITIVE_TABLE_KEYWORDS) and "realtime.messages" not in clean.lower():
            findings.append(
                _make_sup_finding(
                    "SUP-012",
                    file_path,
                    ln,
                    f"Sensitive table added to supabase_realtime publication ({m.group(1).strip()}) without private realtime.messages RLS.",
                    _get_line(lines, ln),
                )
            )

    return findings


# ---------------------------------------------------------------------------
# supabase/config.toml & Frontend/Edge Function Auditor
# ---------------------------------------------------------------------------


def _audit_toml_config(content: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    lines = content.splitlines()
    current_section = ""

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        sec_m = re.match(r"^\[([^\]]+)\]", stripped)
        if sec_m:
            current_section = sec_m.group(1).strip().lower()
            continue

        # SUP-013: PostgREST max_rows > 1000
        m_rows = re.match(r"^max_rows\s*=\s*(\d+)", stripped)
        if m_rows and int(m_rows.group(1)) > 1000:
            findings.append(
                _make_sup_finding(
                    "SUP-013",
                    file_path,
                    idx,
                    f"PostgREST max_rows = {m_rows.group(1)} exceeds safe 1000-row scraping bound.",
                    line,
                )
            )

        # SUP-013: PostgREST schemas exposing auth / storage / pg_catalog
        if current_section.startswith("api") and re.match(r"^(?:schemas|extra_search_path)\s*=", stripped):
            if re.search(r"""["'](?:auth|pg_catalog|vault|supabase_functions)["']""", stripped):
                findings.append(
                    _make_sup_finding(
                        "SUP-013",
                        file_path,
                        idx,
                        "PostgREST API schemas/extra_search_path exposes sensitive internal schema (auth/vault/pg_catalog).",
                        line,
                    )
                )

        # SUP-013: Edge Function verify_jwt = false on non-webhook function
        if current_section.startswith("functions.") and re.match(r"^verify_jwt\s*=\s*false\b", stripped, re.I):
            if not any(tok in current_section for tok in ("webhook", "stripe", "health", "public-callback")):
                findings.append(
                    _make_sup_finding(
                        "SUP-013",
                        file_path,
                        idx,
                        f"Supabase Edge Function [{current_section}] disables verify_jwt = false without webhook designation.",
                        line,
                    )
                )

        # SUP-015: Weak GoTrue auth configuration
        if re.match(r"^enable_confirmations\s*=\s*false\b", stripped, re.I):
            findings.append(
                _make_sup_finding(
                    "SUP-015",
                    file_path,
                    idx,
                    "Supabase Auth disables email confirmation (enable_confirmations = false).",
                    line,
                )
            )
        m_pw = re.match(r"^minimum_password_length\s*=\s*(\d+)", stripped, re.I)
        if m_pw and int(m_pw.group(1)) < 12:
            findings.append(
                _make_sup_finding(
                    "SUP-015",
                    file_path,
                    idx,
                    f"Supabase Auth minimum_password_length = {m_pw.group(1)} is below recommended 12-character baseline.",
                    line,
                )
            )
        if re.match(r"^additional_redirect_urls\s*=", stripped, re.I):
            if re.search(r"""["'](?:\*|https?://\*|http://(?!localhost|127\.0\.0\.1))""", stripped):
                findings.append(
                    _make_sup_finding(
                        "SUP-015",
                        file_path,
                        idx,
                        "Supabase Auth additional_redirect_urls contains wildcard or insecure plaintext http:// redirect.",
                        line,
                    )
                )

    return findings


def _audit_client_or_edge_content(content: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    lines = content.splitlines()
    lower_path = file_path.lower()

    # SUP-007: Exposed SUPABASE_SERVICE_ROLE_KEY in NEXT_PUBLIC_/VITE_/REACT_APP_/EXPO_PUBLIC_ or frontend client
    for m in re.finditer(
        r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC)_[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*\b",
        content,
    ):
        ln = _line_no(content, m.start())
        findings.append(
            _make_sup_finding(
                "SUP-007",
                file_path,
                ln,
                f"Supabase service_role key exposed to browser bundle via public env prefix '{m.group(0)}'.",
                _get_line(lines, ln),
            )
        )

    # SUP-007: Browser/client createClient() passed SERVICE_ROLE_KEY
    is_client_file = bool(
        re.search(r"""['"]use client['"]|window\.|document\.|localStorage""", content)
        or any(seg in lower_path for seg in ("/components/", "/pages/", "/app/", "/client/", "/frontend/", "browser"))
    )
    if is_client_file and re.search(r"createClient\s*\([^)]*SERVICE_ROLE", content, re.IGNORECASE | re.DOTALL):
        m_cc = re.search(r"createClient\s*\([^)]*SERVICE_ROLE", content, re.IGNORECASE | re.DOTALL)
        ln = _line_no(content, m_cc.start()) if m_cc else 1
        findings.append(
            _make_sup_finding(
                "SUP-007",
                file_path,
                ln,
                "Client/frontend Supabase createClient() references SERVICE_ROLE key (bypasses RLS completely).",
                _get_line(lines, ln),
            )
        )

    # SUP-007: Hardcoded JWT with role == 'service_role'
    for m in JWT_TOKEN_RE.finditer(content):
        role = _decode_jwt_role(m.group(0))
        if role == "service_role":
            ln = _line_no(content, m.start())
            findings.append(
                _make_sup_finding(
                    "SUP-007",
                    file_path,
                    ln,
                    "Hardcoded Supabase JWT with role='service_role' detected in source/config.",
                    _get_line(lines, ln),
                )
            )

    # SUP-012: Realtime channel subscription without private: true on sensitive channel
    for m in re.finditer(r"\.channel\s*\(\s*(['\"`])([^'\"`]+)\1([^)]*)\)", content, re.IGNORECASE):
        chan_name = m.group(2).lower()
        opts = m.group(3)
        if any(kw in chan_name for kw in SENSITIVE_TABLE_KEYWORDS) and "private" not in opts.lower():
            ln = _line_no(content, m.start())
            findings.append(
                _make_sup_finding(
                    "SUP-012",
                    file_path,
                    ln,
                    f"Supabase Realtime channel '{m.group(2)}' omits config: {{ private: true }} authorization.",
                    _get_line(lines, ln),
                )
            )

    # SUP-014: Dynamic SQL string interpolation in Supabase Edge Function / RPC wrapper
    for m in re.finditer(
        r"""(?:sql|query|client\.query|pool\.query|postgres\.unsafe)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`""",
        content,
        re.IGNORECASE,
    ):
        ln = _line_no(content, m.start())
        findings.append(
            _make_sup_finding(
                "SUP-014",
                file_path,
                ln,
                "Template-literal SQL interpolation in Edge Function/database query risks SQL injection.",
                _get_line(lines, ln),
            )
        )

    return findings


def audit_supabase_content(content: str, file_path: str) -> List[Finding]:
    """Audit a single file's content against SUP-001..SUP-015."""
    ext = Path(file_path).suffix.lower()
    fname = Path(file_path).name.lower()
    raw_findings: List[Finding] = []

    if ext == ".sql":
        raw_findings.extend(_audit_sql_content(content, file_path))
    elif ext == ".toml" and ("supabase" in file_path.lower() or "config.toml" == fname or "[api]" in content or "[auth]" in content):
        raw_findings.extend(_audit_toml_config(content, file_path))

    # Client/Edge/Env checks apply across JS/TS/ENV/JSON/YAML/SQL
    raw_findings.extend(_audit_client_or_edge_content(content, file_path))

    # Deduplicate by (rule_id, line)
    deduped: List[Finding] = []
    seen: Set[Tuple[str, int]] = set()
    for f in raw_findings:
        key = (f.rule_id, f.line)
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped


def _iter_supabase_files(target: Path) -> Iterable[Path]:
    if target.is_file():
        yield target
        return
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(
            d for d in dirs if d not in {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}
        )
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.suffix.lower() in SUPPORTED_SUPABASE_EXTENSIONS or fname.startswith(".env"):
                yield fpath


def audit_supabase_target(target_path: str | Path) -> List[Finding]:
    """Recursively audit a file or directory against SUP-001..SUP-015."""
    target = Path(target_path)
    if not target.exists():
        raise FileNotFoundError(f"Audit target does not exist: {target}")

    all_findings: List[Finding] = []
    for fpath in _iter_supabase_files(target):
        try:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        all_findings.extend(audit_supabase_content(content, str(fpath)))

    all_findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file_path, f.line, f.rule_id))
    return all_findings


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar II: Supabase PostgreSQL RLS & Edge Security Auditor (SUP-001..SUP-015)"
    )
    parser.add_argument("target", help="File or directory to audit")
    parser.add_argument(
        "--fail-on",
        choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="HIGH",
        help="Minimum severity triggering non-zero exit code (default: HIGH)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    try:
        findings = audit_supabase_target(args.target)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    threshold = SEVERITY_ORDER[args.fail_on]
    blocking = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]

    if args.json:
        print(
            json.dumps(
                {
                    "auditor": "supabase_rls_postgres_auditor",
                    "product": "LS-135 / tool_295",
                    "total_findings": len(findings),
                    "blocking_findings": len(blocking),
                    "findings": [f.to_dict() for f in findings],
                },
                indent=2,
            )
        )
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} - {f.message}")
        print(f"Summary: {len(findings)} findings ({len(blocking)} >= {args.fail_on})")

    return 2 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
