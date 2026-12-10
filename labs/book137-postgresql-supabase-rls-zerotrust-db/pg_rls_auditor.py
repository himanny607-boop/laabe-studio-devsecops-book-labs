#!/usr/bin/env python3
"""
pg_rls_auditor.py — Zero-Dependency PostgreSQL & Supabase RLS Static Security Analyzer.

Implements 20 deterministic Row-Level Security (RLS), privilege boundary, and
Supabase PostgREST/Storage/Realtime audit rules (PGRLS-001 through PGRLS-020).

Pure Python 3.11+ standard library only. No third-party packages required.
Companion to:
  PostgreSQL, Supabase RLS & Zero-Trust Database Security Playbook
  Laabe Studio Zero-Dependency Engineering Manuals (Volume 16)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple


SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}


@dataclass(frozen=True)
class RuleSpec:
    """Metadata descriptor for a deterministic security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    description: str
    remediation: str


@dataclass(frozen=True)
class Finding:
    """Single deterministic security finding emitted by an auditor."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    file_path: str
    line: int
    column: int
    message: str
    remediation: str
    snippet: str = ""
    category: str = "rls"

    def to_dict(self) -> Dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "cwe": self.cwe,
            "category": self.category,
            "file_path": self.file_path,
            "line": self.line,
            "column": self.column,
            "message": self.message,
            "remediation": self.remediation,
            "snippet": self.snippet,
        }


@dataclass(frozen=True)
class SQLStatement:
    """Parsed top-level PostgreSQL statement with source location and comments."""

    raw: str
    cleaned: str
    start_line: int
    start_col: int
    leading_comments: str = ""


RLS_RULES: Dict[str, RuleSpec] = {
    "PGRLS-001": RuleSpec(
        rule_id="PGRLS-001",
        title="Application table missing ENABLE ROW LEVEL SECURITY",
        severity="CRITICAL",
        cwe="CWE-862",
        description=(
            "A table created in an exposed or application schema does not have "
            "ALTER TABLE ... ENABLE ROW LEVEL SECURITY applied. In Supabase and "
            "PostgREST deployments, any table in the exposed schema without RLS "
            "is readable or writable according to broad role grants."
        ),
        remediation=(
            "Execute 'ALTER TABLE <schema>.<table> ENABLE ROW LEVEL SECURITY;' "
            "in the same migration that creates the table, and define explicit "
            "least-privilege policies."
        ),
    ),
    "PGRLS-002": RuleSpec(
        rule_id="PGRLS-002",
        title="Sensitive table missing FORCE ROW LEVEL SECURITY",
        severity="HIGH",
        cwe="CWE-863",
        description=(
            "PostgreSQL table owners bypass RLS policies by default unless "
            "FORCE ROW LEVEL SECURITY is enabled. If the application role owns "
            "the table or runs through a table-owner connection pool, tenant "
            "isolation is silently bypassed."
        ),
        remediation=(
            "Add 'ALTER TABLE <schema>.<table> FORCE ROW LEVEL SECURITY;' and "
            "separate the migration/owner role from the runtime application role."
        ),
    ),
    "PGRLS-003": RuleSpec(
        rule_id="PGRLS-003",
        title="Always-true USING (true) predicate on SELECT/UPDATE/DELETE policy",
        severity="CRITICAL",
        cwe="CWE-284",
        description=(
            "An RLS policy uses an unconditional truthy USING predicate such as "
            "USING (true) or USING (1 = 1), granting unrestricted row visibility "
            "or mutation across all tenants."
        ),
        remediation=(
            "Replace USING (true) with a strict tenant or ownership predicate "
            "such as USING (tenant_id = (SELECT auth.jwt() ->> 'tenant_id')::uuid) "
            "or USING (user_id = (SELECT auth.uid())). For intentionally public "
            "read-only catalogs, restrict to FOR SELECT and annotate with "
            "'-- pg-rls: allow-public-read'."
        ),
    ),
    "PGRLS-004": RuleSpec(
        rule_id="PGRLS-004",
        title="Always-true WITH CHECK (true) predicate on INSERT/UPDATE policy",
        severity="CRITICAL",
        cwe="CWE-284",
        description=(
            "An RLS policy uses WITH CHECK (true) or WITH CHECK (1 = 1), allowing "
            "any matching caller to insert or rewrite rows into arbitrary tenants "
            "or forge ownership columns."
        ),
        remediation=(
            "Constrain WITH CHECK to verify that inserted or updated rows belong "
            "to the authenticated actor or tenant, e.g., "
            "WITH CHECK (user_id = (SELECT auth.uid()))."
        ),
    ),
    "PGRLS-005": RuleSpec(
        rule_id="PGRLS-005",
        title="auth.uid()/auth.jwt() policy missing TO authenticated role restriction",
        severity="HIGH",
        cwe="CWE-285",
        description=(
            "A policy referencing Supabase auth.uid() or auth.jwt() omits an "
            "explicit 'TO authenticated' clause (defaulting to PUBLIC, which "
            "includes anon) or explicitly targets anon/PUBLIC."
        ),
        remediation=(
            "Add 'TO authenticated' to every policy that depends on authenticated "
            "JWT claims so anonymous callers are rejected before predicate evaluation."
        ),
    ),
    "PGRLS-006": RuleSpec(
        rule_id="PGRLS-006",
        title="Client-modifiable user_metadata / raw_user_meta_data used for authorization",
        severity="CRITICAL",
        cwe="CWE-269",
        description=(
            "Supabase JWT user_metadata and auth.users.raw_user_meta_data can be "
            "modified directly by the end user via supabase.auth.updateUser(). "
            "Using these fields in RLS policies or SECURITY DEFINER checks enables "
            "trivial horizontal or vertical privilege escalation."
        ),
        remediation=(
            "Move authorization claims (role, tenant_id, org_id, plan) into "
            "server-controlled app_metadata (raw_app_meta_data) or a server-managed "
            "memberships table queried via a hardened helper."
        ),
    ),
    "PGRLS-007": RuleSpec(
        rule_id="PGRLS-007",
        title="SECURITY DEFINER function missing pinned SET search_path",
        severity="CRITICAL",
        cwe="CWE-426",
        description=(
            "A SECURITY DEFINER function executes with the privileges of its "
            "owner. Without an explicit 'SET search_path = '' ' or "
            "'SET search_path = pg_catalog, public' (excluding mutable schemas), "
            "attackers can shadow operators or functions via search_path hijacking."
        ),
        remediation=(
            "Pin search_path in the function definition: "
            "'SECURITY DEFINER SET search_path = pg_catalog, public' or "
            "'SET search_path = \"\"' with schema-qualified object references."
        ),
    ),
    "PGRLS-008": RuleSpec(
        rule_id="PGRLS-008",
        title="View in exposed schema missing WITH (security_invoker = true)",
        severity="HIGH",
        cwe="CWE-863",
        description=(
            "Prior to enabling security_invoker = true (PostgreSQL 15+), views "
            "execute queries against underlying tables as the view owner, which "
            "silently bypasses RLS policies enforced for the invoking role."
        ),
        remediation=(
            "Recreate or alter the view with 'WITH (security_invoker = true)' "
            "(and 'security_barrier = true' when filtering sensitive columns)."
        ),
    ),
    "PGRLS-009": RuleSpec(
        rule_id="PGRLS-009",
        title="Excessive GRANT ALL or write privileges granted to anon or PUBLIC",
        severity="CRITICAL",
        cwe="CWE-732",
        description=(
            "Granting ALL, INSERT, UPDATE, DELETE, TRUNCATE, or TRIGGER privileges "
            "to anon or PUBLIC on application tables violates least privilege and "
            "turns any RLS misconfiguration into an immediate unauthenticated breach."
        ),
        remediation=(
            "Revoke broad grants from anon and PUBLIC, and grant only minimal "
            "column/table privileges to specific authenticated application roles."
        ),
    ),
    "PGRLS-010": RuleSpec(
        rule_id="PGRLS-010",
        title="Role granted BYPASSRLS or SUPERUSER attribute",
        severity="CRITICAL",
        cwe="CWE-250",
        description=(
            "Granting BYPASSRLS or SUPERUSER to an application or service role "
            "completely disables Row-Level Security enforcement for all sessions "
            "using that credential."
        ),
        remediation=(
            "Remove BYPASSRLS and SUPERUSER from runtime roles. Use dedicated "
            "scoped roles with NOBYPASSRLS and NOSUPERUSER."
        ),
    ),
    "PGRLS-011": RuleSpec(
        rule_id="PGRLS-011",
        title="RLS UPDATE policy missing explicit WITH CHECK clause",
        severity="HIGH",
        cwe="CWE-639",
        description=(
            "An UPDATE policy defines USING (...) without an explicit WITH CHECK "
            "clause. Explicitly declaring WITH CHECK prevents subtle tenant_id or "
            "owner_id reassignment bugs when policy predicates evolve."
        ),
        remediation=(
            "Add an explicit WITH CHECK clause to every FOR UPDATE policy that "
            "enforces immutable tenant/ownership invariants."
        ),
    ),
    "PGRLS-012": RuleSpec(
        rule_id="PGRLS-012",
        title="Unqualified current_setting(..., true) without NULLIF / fail-closed guard",
        severity="HIGH",
        cwe="CWE-636",
        description=(
            "Using current_setting('app.tenant_id', true) directly in a cast or "
            "equality comparison without NULLIF(..., '') can fail on empty-string "
            "session variables or match empty tenant_id values instead of failing closed."
        ),
        remediation=(
            "Wrap session GUC lookups in NULLIF, e.g., "
            "NULLIF(current_setting('app.tenant_id', true), '')::uuid, and "
            "validate non-null tenant context."
        ),
    ),
    "PGRLS-013": RuleSpec(
        rule_id="PGRLS-013",
        title="Supabase storage.objects policy missing folder or owner isolation",
        severity="HIGH",
        cwe="CWE-284",
        description=(
            "A policy on storage.objects filters only on bucket_id (or lacks any "
            "path/owner check), allowing any authenticated or anonymous user to "
            "read, overwrite, or delete other tenants' objects in the bucket."
        ),
        remediation=(
            "Enforce tenant/user path prefix isolation using "
            "(storage.foldername(name))[1] = (SELECT auth.uid()::text) or "
            "owner_id = (SELECT auth.uid()::text)."
        ),
    ),
    "PGRLS-014": RuleSpec(
        rule_id="PGRLS-014",
        title="Unindexed RLS predicate column risks sequential scan DoS",
        severity="MEDIUM",
        cwe="CWE-400",
        description=(
            "An RLS policy filters on a tenant or ownership column (such as "
            "tenant_id, org_id, or user_id) that lacks a supporting B-tree index "
            "on the table, causing full sequential scans on every authorized query."
        ),
        remediation=(
            "Create a B-tree index on the RLS predicate column using "
            "'CREATE INDEX CONCURRENTLY idx_<table>_<col> ON <table> (<col>);'."
        ),
    ),
    "PGRLS-015": RuleSpec(
        rule_id="PGRLS-015",
        title="Permissive OR bypass pattern in RLS policy predicate",
        severity="CRITICAL",
        cwe="CWE-863",
        description=(
            "An RLS predicate contains an OR branch that short-circuits access "
            "control (such as OR true, OR 1=1, or OR auth.role() = 'anon'), "
            "nullifying the tenant isolation check."
        ),
        remediation=(
            "Remove permissive OR fallback branches and isolate distinct access "
            "modes into separate, tightly scoped policies."
        ),
    ),
    "PGRLS-016": RuleSpec(
        rule_id="PGRLS-016",
        title="EXECUTE on SECURITY DEFINER function not revoked from PUBLIC/anon",
        severity="HIGH",
        cwe="CWE-732",
        description=(
            "PostgreSQL grants EXECUTE privilege to PUBLIC on newly created "
            "functions by default. Leaving EXECUTE granted to PUBLIC or anon on "
            "a SECURITY DEFINER function exposes privileged RPCs over PostgREST."
        ),
        remediation=(
            "Immediately follow the function definition with "
            "'REVOKE ALL ON FUNCTION <schema>.<fn>(<args>) FROM PUBLIC, anon;' "
            "and grant EXECUTE only to explicitly authorized roles."
        ),
    ),
    "PGRLS-017": RuleSpec(
        rule_id="PGRLS-017",
        title="Materialized view exposed in public API schema bypasses RLS",
        severity="HIGH",
        cwe="CWE-200",
        description=(
            "PostgreSQL materialized views do not support Row-Level Security. "
            "Placing a materialized view in the PostgREST-exposed public schema "
            "allows any role with SELECT privilege to read all tenants' rows."
        ),
        remediation=(
            "Move materialized views into a private non-exposed schema (e.g., "
            "analytics or private) and revoke SELECT from anon and authenticated."
        ),
    ),
    "PGRLS-018": RuleSpec(
        rule_id="PGRLS-018",
        title="Supabase Realtime publication broadcasts table without RLS enabled",
        severity="CRITICAL",
        cwe="CWE-200",
        description=(
            "Adding a table to the supabase_realtime publication without enabling "
            "RLS allows subscribed clients to stream row change payloads across "
            "tenant boundaries."
        ),
        remediation=(
            "Enable and force RLS with strict SELECT policies on every table "
            "added to supabase_realtime before publishing WAL changes."
        ),
    ),
    "PGRLS-019": RuleSpec(
        rule_id="PGRLS-019",
        title="Unwrapped auth.uid()/auth.jwt() in RLS policy prevents InitPlan caching",
        severity="MEDIUM",
        cwe="CWE-400",
        description=(
            "Calling auth.uid() or auth.jwt() directly in an RLS policy forces "
            "PostgreSQL to evaluate the function per candidate row instead of "
            "caching the value once per statement via a scalar InitPlan subquery."
        ),
        remediation=(
            "Wrap Supabase auth calls in a scalar SELECT subquery: "
            "(SELECT auth.uid()) or (SELECT auth.jwt())."
        ),
    ),
    "PGRLS-020": RuleSpec(
        rule_id="PGRLS-020",
        title="Incomplete DELETE policy coverage or conflicting RESTRICTIVE/PERMISSIVE guard",
        severity="MEDIUM",
        cwe="CWE-862",
        description=(
            "Either a table defines RESTRICTIVE policies without any PERMISSIVE "
            "policy (which silently blocks all access), or it defines granular "
            "SELECT/INSERT/UPDATE policies while omitting an explicit DELETE "
            "policy, leaving deletion posture ambiguous."
        ),
        remediation=(
            "Pair every RESTRICTIVE tenant guard with explicit PERMISSIVE action "
            "policies, and define an explicit FOR DELETE policy (or FOR ALL) so "
            "all four CRUD operations have documented authorization intent."
        ),
    ),
}


SENSITIVE_TABLE_HINTS: Tuple[str, ...] = (
    "user",
    "account",
    "billing",
    "invoice",
    "payment",
    "order",
    "secret",
    "token",
    "api_key",
    "audit",
    "tenant",
    "org",
    "profile",
    "document",
    "message",
    "transaction",
    "customer",
    "session",
    "credential",
    "ledger",
    "wallet",
    "payout",
    "subscription",
    "patient",
    "medical",
    "payroll",
)

SYSTEM_SCHEMAS: Set[str] = {
    "pg_catalog",
    "pg_temp",
    "information_schema",
    "auth",
    "storage",
    "extensions",
    "graphql",
    "graphql_public",
    "realtime",
    "vault",
    "pgbouncer",
    "supabase_migrations",
    "net",
    "cron",
}

RLS_PREDICATE_COLUMNS: Tuple[str, ...] = (
    "tenant_id",
    "org_id",
    "organization_id",
    "workspace_id",
    "account_id",
    "user_id",
    "owner_id",
    "team_id",
    "company_id",
)


def _line_col_at(text: str, offset: int) -> Tuple[int, int]:
    """Compute 1-based (line, column) for a byte/char offset."""
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    col = offset + 1 if last_nl == -1 else offset - last_nl
    return line, col


def _snippet_at(lines: Sequence[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:200]
    return ""


def split_sql_statements(sql: str) -> List[SQLStatement]:
    """
    PostgreSQL-aware SQL statement splitter.

    Handles:
      - Single-line comments: -- ...
      - Nested block comments: /* ... /* ... */ ... */
      - Single-quoted string literals with '' and E'\\'' escapes
      - Double-quoted identifiers with "" escapes
      - PostgreSQL dollar-quoted blocks: $$ ... $$ and $tag$ ... $tag$
    """
    statements: List[SQLStatement] = []
    n = len(sql)
    i = 0

    raw_buf: List[str] = []
    clean_buf: List[str] = []
    leading_comments: List[str] = []
    stmt_start_offset: Optional[int] = None

    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        # Line comment --
        if ch == "-" and nxt == "-":
            start = i
            while i < n and sql[i] != "\n":
                i += 1
            comment_txt = sql[start:i]
            if stmt_start_offset is None:
                leading_comments.append(comment_txt)
            else:
                raw_buf.append(comment_txt)
                clean_buf.append(" ")
            continue

        # Nested block comment /* ... */
        if ch == "/" and nxt == "*":
            start = i
            depth = 1
            i += 2
            while i < n and depth > 0:
                if sql[i] == "/" and i + 1 < n and sql[i + 1] == "*":
                    depth += 1
                    i += 2
                elif sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            comment_txt = sql[start:i]
            if stmt_start_offset is None:
                leading_comments.append(comment_txt)
            else:
                raw_buf.append(comment_txt)
                clean_buf.append(" ")
            continue

        # Whitespace before statement start
        if stmt_start_offset is None and ch.isspace():
            i += 1
            continue

        # Semicolon terminates statement
        if ch == ";":
            if stmt_start_offset is not None:
                raw_buf.append(";")
                raw_stmt = "".join(raw_buf).strip()
                cleaned_stmt = "".join(clean_buf).strip()
                if cleaned_stmt:
                    line, col = _line_col_at(sql, stmt_start_offset)
                    statements.append(
                        SQLStatement(
                            raw=raw_stmt,
                            cleaned=cleaned_stmt,
                            start_line=line,
                            start_col=col,
                            leading_comments="\n".join(leading_comments),
                        )
                    )
                raw_buf = []
                clean_buf = []
                leading_comments = []
                stmt_start_offset = None
            i += 1
            continue

        if stmt_start_offset is None:
            stmt_start_offset = i

        # Dollar-quoted string $tag$...$tag$
        if ch == "$":
            m_tag = re.match(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$", sql[i:])
            if m_tag:
                tag = m_tag.group(0)
                end_idx = sql.find(tag, i + len(tag))
                if end_idx == -1:
                    chunk = sql[i:]
                    i = n
                else:
                    chunk = sql[i : end_idx + len(tag)]
                    i = end_idx + len(tag)
                raw_buf.append(chunk)
                clean_buf.append(chunk)
                continue

        # Single-quoted string (including E'...')
        if ch == "'":
            is_escape = (
                len(clean_buf) > 0
                and clean_buf[-1] in ("E", "e")
                and (len(clean_buf) == 1 or not clean_buf[-2].isalnum())
            )
            start = i
            i += 1
            while i < n:
                if is_escape and sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            chunk = sql[start:i]
            raw_buf.append(chunk)
            clean_buf.append(chunk)
            continue

        # Double-quoted identifier
        if ch == '"':
            start = i
            i += 1
            while i < n:
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            chunk = sql[start:i]
            raw_buf.append(chunk)
            clean_buf.append(chunk)
            continue

        raw_buf.append(ch)
        clean_buf.append(ch)
        i += 1

    # Flush trailing statement without semicolon
    if stmt_start_offset is not None:
        raw_stmt = "".join(raw_buf).strip()
        cleaned_stmt = "".join(clean_buf).strip()
        if cleaned_stmt:
            line, col = _line_col_at(sql, stmt_start_offset)
            statements.append(
                SQLStatement(
                    raw=raw_stmt,
                    cleaned=cleaned_stmt,
                    start_line=line,
                    start_col=col,
                    leading_comments="\n".join(leading_comments),
                )
            )

    return statements


def normalize_ident(ident: str) -> str:
    """Normalize a PostgreSQL identifier (strip quotes, lowercase unquoted)."""
    parts = [p.strip() for p in ident.strip().split(".")]
    normed: List[str] = []
    for p in parts:
        if p.startswith('"') and p.endswith('"') and len(p) >= 2:
            normed.append(p[1:-1].replace('""', '"').lower())
        else:
            normed.append(p.lower())
    return ".".join(normed)


def split_schema_table(name: str) -> Tuple[str, str]:
    """Return (schema, table) defaulting schema to 'public' when unqualified."""
    norm = normalize_ident(name)
    if "." in norm:
        schema, table = norm.split(".", 1)
        return schema, table
    return "public", norm


def _is_sensitive_table(table_name: str, comments: str) -> bool:
    if "@sensitive" in comments.lower():
        return True
    t = table_name.lower()
    return any(hint in t for hint in SENSITIVE_TABLE_HINTS)


def _extract_balanced_parens(text: str, start_idx: int) -> Tuple[str, int]:
    """Extract content inside balanced parentheses starting at start_idx ('(')."""
    if start_idx >= len(text) or text[start_idx] != "(":
        return "", start_idx
    depth = 0
    i = start_idx
    in_sq = False
    in_dq = False
    while i < len(text):
        ch = text[i]
        if ch == "'" and not in_dq:
            if in_sq and i + 1 < len(text) and text[i + 1] == "'":
                i += 2
                continue
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            if in_dq and i + 1 < len(text) and text[i + 1] == '"':
                i += 2
                continue
            in_dq = not in_dq
        elif not in_sq and not in_dq:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[start_idx + 1 : i], i + 1
        i += 1
    return text[start_idx + 1 :], len(text)


def _extract_clause_expr(stmt_text: str, keyword: str) -> Optional[str]:
    """Extract parenthesized expression following USING or WITH CHECK."""
    pattern = re.compile(rf"\b{keyword}\s*\(", re.IGNORECASE)
    m = pattern.search(stmt_text)
    if not m:
        return None
    open_paren = m.end() - 1
    expr, _ = _extract_balanced_parens(stmt_text, open_paren)
    return expr.strip()


def _is_always_true(expr: str) -> bool:
    """Return True if an RLS predicate simplifies to an unconditional truthy expression."""
    compact = re.sub(r"\s+", " ", expr.strip()).lower()
    # Strip outer redundant parens
    while compact.startswith("(") and compact.endswith(")"):
        inner, end_idx = _extract_balanced_parens(compact, 0)
        if end_idx == len(compact):
            compact = inner.strip()
        else:
            break
    return compact in {"true", "1 = 1", "1=1", "'t'::boolean", "'true'::boolean", "not false"}


def _has_unwrapped_auth_call(expr: str) -> bool:
    """Detect auth.uid() or auth.jwt() not wrapped inside a scalar (SELECT ...) InitPlan."""
    for m in re.finditer(r"\bauth\.(?:uid|jwt|role)\s*\(\s*\)", expr, re.IGNORECASE):
        prefix = expr[: m.start()]
        # Look backward for '(select ' without an intervening closing ')'
        if not re.search(r"\(\s*select\s+[^)]*$", prefix, re.IGNORECASE):
            return True
    return False


@dataclass
class _TableMeta:
    schema: str
    name: str
    fqname: str
    file_path: str
    line: int
    col: int
    snippet: str
    sensitive: bool
    indexed_columns: Set[str] = field(default_factory=set)
    rls_enabled: bool = False
    rls_forced: bool = False
    policy_actions: Set[str] = field(default_factory=set)
    permissive_count: int = 0
    restrictive_count: int = 0
    predicate_columns: List[Tuple[str, str, int, int, str]] = field(default_factory=list)


@dataclass
class _DefinerFuncMeta:
    fqname: str
    base_name: str
    file_path: str
    line: int
    col: int
    snippet: str
    revoked_from_public: bool = False


class PgRlsAuditor:
    """
    Deterministic PostgreSQL & Supabase Row-Level Security static auditor.
    Supports auditing single SQL strings, individual files, or multi-file
    migration directories with cross-statement state correlation.
    """

    def __init__(self) -> None:
        self.rules = RLS_RULES

    def _emit(
        self,
        findings: List[Finding],
        rule_id: str,
        file_path: str,
        line: int,
        col: int,
        message: str,
        snippet: str = "",
    ) -> None:
        spec = self.rules[rule_id]
        findings.append(
            Finding(
                rule_id=spec.rule_id,
                title=spec.title,
                severity=spec.severity,
                cwe=spec.cwe,
                file_path=file_path,
                line=line,
                column=col,
                message=message,
                remediation=spec.remediation,
                snippet=snippet,
                category="rls",
            )
        )

    def audit_sql(self, sql: str, file_path: str = "<memory>.sql") -> List[Finding]:
        """Audit a single SQL document and return sorted findings."""
        return self.audit_documents([(file_path, sql)])

    def audit_files(self, paths: Sequence[Path]) -> List[Finding]:
        """Audit one or more SQL files together (sharing schema/RLS state across migrations)."""
        docs: List[Tuple[str, str]] = []
        for p in sorted(paths):
            docs.append((str(p), p.read_text(encoding="utf-8", errors="replace")))
        return self.audit_documents(docs)

    def audit_documents(self, documents: Sequence[Tuple[str, str]]) -> List[Finding]:
        """Audit an ordered sequence of (file_path, sql_text) documents."""
        findings: List[Finding] = []
        tables: Dict[str, _TableMeta] = {}
        rls_enabled_tables: Set[str] = set()
        rls_forced_tables: Set[str] = set()
        definer_funcs: Dict[str, _DefinerFuncMeta] = {}
        revoked_funcs: Set[str] = set()
        realtime_tables: List[Tuple[str, str, int, int, str]] = []
        table_indexes: Dict[str, Set[str]] = {}

        for file_path, sql in documents:
            lines = sql.splitlines()
            stmts = split_sql_statements(sql)

            for stmt in stmts:
                c = stmt.cleaned
                snip = _snippet_at(lines, stmt.start_line)

                # 1. CREATE TABLE
                m_ct = re.match(
                    r"^CREATE\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:TEMPORARY\s+|TEMP\s+|UNLOGGED\s+)?TABLE\s+"
                    r"(?:IF\s+NOT\s+EXISTS\s+)?([\"A-Za-z0-9_.]+)",
                    c,
                    re.IGNORECASE,
                )
                if m_ct:
                    is_temp = bool(
                        re.match(r"^CREATE\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:TEMPORARY|TEMP)\b", c, re.IGNORECASE)
                    )
                    schema, tbl = split_schema_table(m_ct.group(1))
                    fq = f"{schema}.{tbl}"
                    if not is_temp and schema not in SYSTEM_SCHEMAS:
                        indexed_cols: Set[str] = set()
                        # Detect inline PRIMARY KEY / UNIQUE columns
                        paren_pos = c.find("(")
                        if paren_pos != -1:
                            body, _ = _extract_balanced_parens(c, paren_pos)
                            for m_pk in re.finditer(
                                r"\bPRIMARY\s+KEY\s*\(\s*([\"A-Za-z0-9_]+)", body, re.IGNORECASE
                            ):
                                indexed_cols.add(normalize_ident(m_pk.group(1)))
                            for m_uk in re.finditer(
                                r"\bUNIQUE\s*\(\s*([\"A-Za-z0-9_]+)", body, re.IGNORECASE
                            ):
                                indexed_cols.add(normalize_ident(m_uk.group(1)))
                            for m_col_pk in re.finditer(
                                r"(?:^|,)\s*([\"A-Za-z0-9_]+)\s+[^,]*(?:PRIMARY\s+KEY|UNIQUE)\b",
                                body,
                                re.IGNORECASE,
                            ):
                                indexed_cols.add(normalize_ident(m_col_pk.group(1)))
                        tables[fq] = _TableMeta(
                            schema=schema,
                            name=tbl,
                            fqname=fq,
                            file_path=file_path,
                            line=stmt.start_line,
                            col=stmt.start_col,
                            snippet=snip,
                            sensitive=_is_sensitive_table(tbl, stmt.leading_comments),
                            indexed_columns=indexed_cols,
                        )
                    continue

                # 2. ALTER TABLE ... ENABLE / FORCE ROW LEVEL SECURITY
                m_alt = re.match(
                    r"^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([\"A-Za-z0-9_.]+)\s+(.*)$",
                    c,
                    re.IGNORECASE | re.DOTALL,
                )
                if m_alt:
                    schema, tbl = split_schema_table(m_alt.group(1))
                    fq = f"{schema}.{tbl}"
                    rest = m_alt.group(2)
                    if re.search(r"\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b", rest, re.IGNORECASE):
                        rls_enabled_tables.add(fq)
                    if re.search(r"\bFORCE\s+ROW\s+LEVEL\s+SECURITY\b", rest, re.IGNORECASE):
                        rls_forced_tables.add(fq)
                    continue

                # 3. CREATE [UNIQUE] INDEX ... ON <table> (<col1>, ...)
                m_idx = re.match(
                    r"^CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?"
                    r"(?:[\"`A-Za-z0-9_]+\s+)?ON\s+(?:ONLY\s+)?([\"A-Za-z0-9_.]+)\s*"
                    r"(?:USING\s+[A-Za-z0-9_]+\s*)?\(([^)]+)\)",
                    c,
                    re.IGNORECASE,
                )
                if m_idx:
                    schema, tbl = split_schema_table(m_idx.group(1))
                    fq = f"{schema}.{tbl}"
                    cols_raw = m_idx.group(2).split(",")
                    if cols_raw:
                        # Leading column of B-tree index satisfies equality lookup
                        lead_col = cols_raw[0].strip().split()[0].strip("()")
                        table_indexes.setdefault(fq, set()).add(normalize_ident(lead_col))
                    continue

                # 4. CREATE POLICY ...
                m_pol = re.match(
                    r"^CREATE\s+POLICY\s+([\"A-Za-z0-9_]+)\s+ON\s+([\"A-Za-z0-9_.]+)\b",
                    c,
                    re.IGNORECASE,
                )
                if m_pol:
                    pol_name = normalize_ident(m_pol.group(1))
                    schema, tbl = split_schema_table(m_pol.group(2))
                    fq = f"{schema}.{tbl}"
                    rest = c[m_pol.end() :]

                    mode = "PERMISSIVE"
                    m_mode = re.search(r"\bAS\s+(PERMISSIVE|RESTRICTIVE)\b", rest, re.IGNORECASE)
                    if m_mode:
                        mode = m_mode.group(1).upper()

                    action = "ALL"
                    m_for = re.search(
                        r"\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b", rest, re.IGNORECASE
                    )
                    if m_for:
                        action = m_for.group(1).upper()

                    # Roles targeted by TO clause (before USING / WITH CHECK)
                    header_end = len(rest)
                    for kw in (r"\bUSING\s*\(", r"\bWITH\s+CHECK\s*\("):
                        mk = re.search(kw, rest, re.IGNORECASE)
                        if mk and mk.start() < header_end:
                            header_end = mk.start()
                    header = rest[:header_end]
                    roles: List[str] = []
                    m_to = re.search(r"\bTO\s+(.+)$", header, re.IGNORECASE | re.DOTALL)
                    if m_to:
                        roles = [normalize_ident(r) for r in m_to.group(1).split(",") if r.strip()]

                    using_expr = _extract_clause_expr(rest, "USING")
                    check_expr = _extract_clause_expr(rest, r"WITH\s+CHECK")
                    combined_expr = " ".join(x for x in (using_expr, check_expr) if x)

                    # Track policy coverage on known tables
                    if fq in tables:
                        tmeta = tables[fq]
                        tmeta.policy_actions.add(action)
                        if mode == "RESTRICTIVE":
                            tmeta.restrictive_count += 1
                        else:
                            tmeta.permissive_count += 1
                        for pcol in RLS_PREDICATE_COLUMNS:
                            if re.search(rf"\b{pcol}\b", combined_expr, re.IGNORECASE):
                                tmeta.predicate_columns.append(
                                    (pcol, file_path, stmt.start_line, stmt.start_col, snip)
                                )

                    allow_public_read = "allow-public-read" in stmt.leading_comments.lower()

                    # PGRLS-003: Always-true USING (true)
                    if using_expr is not None and _is_always_true(using_expr):
                        if not (action == "SELECT" and allow_public_read):
                            self._emit(
                                findings,
                                "PGRLS-003",
                                file_path,
                                stmt.start_line,
                                stmt.start_col,
                                f"Policy '{pol_name}' on '{fq}' ({action}) uses always-true USING ({using_expr}).",
                                snip,
                            )

                    # PGRLS-004: Always-true WITH CHECK (true)
                    if check_expr is not None and _is_always_true(check_expr):
                        self._emit(
                            findings,
                            "PGRLS-004",
                            file_path,
                            stmt.start_line,
                            stmt.start_col,
                            f"Policy '{pol_name}' on '{fq}' ({action}) uses always-true WITH CHECK ({check_expr}).",
                            snip,
                        )

                    # PGRLS-005: auth.uid()/auth.jwt() missing TO authenticated
                    uses_auth_claim = bool(
                        re.search(r"\bauth\.(?:uid|jwt)\s*\(\s*\)", combined_expr, re.IGNORECASE)
                    )
                    if uses_auth_claim:
                        if not roles or "public" in roles or "anon" in roles:
                            target_desc = ", ".join(roles) if roles else "PUBLIC (implicit)"
                            self._emit(
                                findings,
                                "PGRLS-005",
                                file_path,
                                stmt.start_line,
                                stmt.start_col,
                                (
                                    f"Policy '{pol_name}' on '{fq}' references auth.uid()/auth.jwt() "
                                    f"but targets {target_desc} instead of 'TO authenticated'."
                                ),
                                snip,
                            )

                    # PGRLS-006: Untrusted user_metadata / raw_user_meta_data
                    if re.search(
                        r"\b(?:raw_user_meta_data|user_metadata)\b", combined_expr, re.IGNORECASE
                    ):
                        self._emit(
                            findings,
                            "PGRLS-006",
                            file_path,
                            stmt.start_line,
                            stmt.start_col,
                            (
                                f"Policy '{pol_name}' on '{fq}' authorizes using client-modifiable "
                                "user_metadata / raw_user_meta_data."
                            ),
                            snip,
                        )

                    # PGRLS-011: UPDATE policy missing explicit WITH CHECK
                    if action == "UPDATE" and using_expr is not None and check_expr is None:
                        self._emit(
                            findings,
                            "PGRLS-011",
                            file_path,
                            stmt.start_line,
                            stmt.start_col,
                            (
                                f"UPDATE policy '{pol_name}' on '{fq}' omits an explicit "
                                "WITH CHECK clause, risking cross-tenant column reassignment."
                            ),
                            snip,
                        )

                    # PGRLS-012: Unqualified current_setting(..., true) without NULLIF
                    if re.search(
                        r"current_setting\s*\([^)]*,\s*true\s*\)", combined_expr, re.IGNORECASE
                    ):
                        if not re.search(
                            r"\bNULLIF\s*\(\s*current_setting\s*\(", combined_expr, re.IGNORECASE
                        ):
                            self._emit(
                                findings,
                                "PGRLS-012",
                                file_path,
                                stmt.start_line,
                                stmt.start_col,
                                (
                                    f"Policy '{pol_name}' on '{fq}' uses current_setting(..., true) "
                                    "without NULLIF(..., '') fail-closed guard."
                                ),
                                snip,
                            )

                    # PGRLS-013: storage.objects policy missing folder/owner isolation
                    if fq == "storage.objects":
                        has_isolation = bool(
                            re.search(
                                r"storage\.foldername\s*\(|\bowner_id\b|\bowner\b|\bauth\.uid\s*\(\s*\)|"
                                r"\bauth\.jwt\s*\(\s*\)",
                                combined_expr,
                                re.IGNORECASE,
                            )
                        )
                        if not has_isolation:
                            self._emit(
                                findings,
                                "PGRLS-013",
                                file_path,
                                stmt.start_line,
                                stmt.start_col,
                                (
                                    f"Storage policy '{pol_name}' on 'storage.objects' lacks "
                                    "folder-prefix or owner isolation."
                                ),
                                snip,
                            )

                    # PGRLS-015: Permissive OR bypass pattern
                    if re.search(
                        r"\bOR\s+(?:true\b|1\s*=\s*1\b|auth\.role\s*\(\s*\)\s*=\s*'anon'|"
                        r"current_user\s*=\s*'anon')",
                        combined_expr,
                        re.IGNORECASE,
                    ):
                        self._emit(
                            findings,
                            "PGRLS-015",
                            file_path,
                            stmt.start_line,
                            stmt.start_col,
                            (
                                f"Policy '{pol_name}' on '{fq}' contains a permissive OR "
                                "bypass branch that defeats tenant isolation."
                            ),
                            snip,
                        )

                    # PGRLS-019: Unwrapped auth.uid()/auth.jwt() without (SELECT ...) InitPlan
                    if _has_unwrapped_auth_call(combined_expr):
                        self._emit(
                            findings,
                            "PGRLS-019",
                            file_path,
                            stmt.start_line,
                            stmt.start_col,
                            (
                                f"Policy '{pol_name}' on '{fq}' calls auth.uid()/auth.jwt() "
                                "without a (SELECT ...) InitPlan wrapper."
                            ),
                            snip,
                        )
                    continue

                # 5. CREATE [OR REPLACE] FUNCTION ... SECURITY DEFINER
                m_fn = re.match(
                    r"^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([\"A-Za-z0-9_.]+)\s*\(",
                    c,
                    re.IGNORECASE,
                )
                if m_fn:
                    fn_schema, fn_base = split_schema_table(m_fn.group(1))
                    fn_fq = f"{fn_schema}.{fn_base}"
                    is_definer = bool(re.search(r"\bSECURITY\s+DEFINER\b", c, re.IGNORECASE))
                    if is_definer:
                        definer_funcs[fn_fq] = _DefinerFuncMeta(
                            fqname=fn_fq,
                            base_name=fn_base,
                            file_path=file_path,
                            line=stmt.start_line,
                            col=stmt.start_col,
                            snippet=snip,
                        )
                        # PGRLS-007: Must have SET search_path = '' or pg_catalog...
                        m_sp = re.search(
                            r"\bSET\s+search_path\s*(?:=|TO)\s*([^\n;]+)",
                            c,
                            re.IGNORECASE,
                        )
                        safe_sp = False
                        if m_sp:
                            sp_val = m_sp.group(1).strip()
                            if re.match(r"^''|\"\"|pg_catalog\b", sp_val, re.IGNORECASE):
                                if "$user" not in sp_val.lower():
                                    safe_sp = True
                        if not safe_sp:
                            self._emit(
                                findings,
                                "PGRLS-007",
                                file_path,
                                stmt.start_line,
                                stmt.start_col,
                                (
                                    f"SECURITY DEFINER function '{fn_fq}' lacks a safe pinned "
                                    "SET search_path (e.g., '' or pg_catalog, public)."
                                ),
                                snip,
                            )
                        # PGRLS-006 inside SECURITY DEFINER function body
                        if re.search(r"\b(?:raw_user_meta_data|user_metadata)\b", c, re.IGNORECASE):
                            self._emit(
                                findings,
                                "PGRLS-006",
                                file_path,
                                stmt.start_line,
                                stmt.start_col,
                                (
                                    f"SECURITY DEFINER function '{fn_fq}' references "
                                    "client-modifiable user_metadata / raw_user_meta_data."
                                ),
                                snip,
                            )
                    continue

                # 6. REVOKE ... ON FUNCTION ... FROM PUBLIC / anon (tracks PGRLS-016)
                m_rev = re.match(
                    r"^REVOKE\s+(?:ALL(?:\s+PRIVILEGES)?|EXECUTE)\s+ON\s+FUNCTION\s+"
                    r"([\"A-Za-z0-9_.]+)\s*\([^)]*\)\s+FROM\s+(.+)$",
                    c,
                    re.IGNORECASE | re.DOTALL,
                )
                if m_rev:
                    fn_schema, fn_base = split_schema_table(m_rev.group(1))
                    targets = {normalize_ident(t) for t in m_rev.group(2).split(",")}
                    if "public" in targets:
                        revoked_funcs.add(f"{fn_schema}.{fn_base}")
                        revoked_funcs.add(fn_base)
                    continue

                # 7. CREATE MATERIALIZED VIEW (PGRLS-017)
                m_mv = re.match(
                    r"^CREATE\s+MATERIALIZED\s+VIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?([\"A-Za-z0-9_.]+)",
                    c,
                    re.IGNORECASE,
                )
                if m_mv:
                    mv_schema, mv_name = split_schema_table(m_mv.group(1))
                    if mv_schema == "public":
                        self._emit(
                            findings,
                            "PGRLS-017",
                            file_path,
                            stmt.start_line,
                            stmt.start_col,
                            (
                                f"Materialized view '{mv_schema}.{mv_name}' is created in the "
                                "exposed 'public' schema where RLS cannot be enforced."
                            ),
                            snip,
                        )
                    continue

                # 8. CREATE [OR REPLACE] VIEW (PGRLS-008)
                m_vw = re.match(
                    r"^CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMP\s+|TEMPORARY\s+)?VIEW\s+"
                    r"([\"A-Za-z0-9_.]+)\b",
                    c,
                    re.IGNORECASE,
                )
                if m_vw:
                    vw_schema, vw_name = split_schema_table(m_vw.group(1))
                    if vw_schema not in SYSTEM_SCHEMAS:
                        has_invoker = bool(
                            re.search(
                                r"\bWITH\s*\([^)]*security_invoker\s*=\s*(?:true|on|1)\b",
                                c,
                                re.IGNORECASE,
                            )
                        )
                        if not has_invoker:
                            self._emit(
                                findings,
                                "PGRLS-008",
                                file_path,
                                stmt.start_line,
                                stmt.start_col,
                                (
                                    f"View '{vw_schema}.{vw_name}' omits "
                                    "'WITH (security_invoker = true)' and executes with owner privileges."
                                ),
                                snip,
                            )
                    continue

                # 9. GRANT ... ON [TABLE] ... TO anon / PUBLIC (PGRLS-009)
                m_gr = re.match(
                    r"^GRANT\s+(.+?)\s+ON\s+(?:ALL\s+TABLES\s+IN\s+SCHEMA\s+([\"A-Za-z0-9_]+)|"
                    r"(?:TABLE\s+)?([\"A-Za-z0-9_.,\s]+?))\s+TO\s+(.+)$",
                    c,
                    re.IGNORECASE | re.DOTALL,
                )
                if m_gr and not re.search(r"\bON\s+(?:SCHEMA|FUNCTION|SEQUENCE|DATABASE)\b", c, re.IGNORECASE):
                    privs = m_gr.group(1).upper()
                    grantees = [
                        normalize_ident(g.split()[0])
                        for g in m_gr.group(4).split(",")
                        if g.strip()
                    ]
                    risky_grantees = [g for g in grantees if g in {"anon", "public"}]
                    risky_privs = bool(
                        re.search(
                            r"\b(?:ALL|INSERT|UPDATE|DELETE|TRUNCATE|REFERENCES|TRIGGER)\b",
                            privs,
                        )
                    )
                    if risky_grantees and risky_privs:
                        target_obj = (m_gr.group(2) or m_gr.group(3) or "").strip()
                        self._emit(
                            findings,
                            "PGRLS-009",
                            file_path,
                            stmt.start_line,
                            stmt.start_col,
                            (
                                f"Excessive privilege grant ({privs.strip()}) on '{target_obj}' "
                                f"to {', '.join(risky_grantees)}."
                            ),
                            snip,
                        )
                    continue

                # 10. CREATE/ALTER ROLE ... BYPASSRLS / SUPERUSER (PGRLS-010)
                m_role = re.match(
                    r"^(?:CREATE|ALTER)\s+(?:ROLE|USER)\s+([\"A-Za-z0-9_]+)\b(.*)$",
                    c,
                    re.IGNORECASE | re.DOTALL,
                )
                if m_role:
                    role_name = normalize_ident(m_role.group(1))
                    role_opts = m_role.group(2)
                    has_bypass = bool(re.search(r"(?<!NO)\bBYPASSRLS\b", role_opts, re.IGNORECASE))
                    has_super = bool(re.search(r"(?<!NO)\bSUPERUSER\b", role_opts, re.IGNORECASE))
                    if has_bypass or has_super:
                        attrs = []
                        if has_bypass:
                            attrs.append("BYPASSRLS")
                        if has_super:
                            attrs.append("SUPERUSER")
                        self._emit(
                            findings,
                            "PGRLS-010",
                            file_path,
                            stmt.start_line,
                            stmt.start_col,
                            (
                                f"Role '{role_name}' is granted {'/'.join(attrs)}, "
                                "disabling Row-Level Security enforcement."
                            ),
                            snip,
                        )
                    continue

                # 11. Supabase Realtime publication (PGRLS-018)
                m_pub = re.match(
                    r"^(?:ALTER|CREATE)\s+PUBLICATION\s+([\"A-Za-z0-9_]+)\s+"
                    r"(?:ADD\s+TABLE|FOR\s+TABLE)\s+(.+)$",
                    c,
                    re.IGNORECASE | re.DOTALL,
                )
                if m_pub:
                    pub_name = normalize_ident(m_pub.group(1))
                    if "realtime" in pub_name:
                        for raw_tbl in m_pub.group(2).split(","):
                            tok = raw_tbl.strip().split()[0]
                            if tok:
                                ps, pt = split_schema_table(tok)
                                realtime_tables.append(
                                    (f"{ps}.{pt}", file_path, stmt.start_line, stmt.start_col, snip)
                                )
                    continue

        # --- Post-pass cross-statement checks ---
        for fq, tmeta in tables.items():
            tmeta.rls_enabled = fq in rls_enabled_tables
            tmeta.rls_forced = fq in rls_forced_tables
            tmeta.indexed_columns.update(table_indexes.get(fq, set()))

            # PGRLS-001: Missing ENABLE ROW LEVEL SECURITY
            if not tmeta.rls_enabled:
                self._emit(
                    findings,
                    "PGRLS-001",
                    tmeta.file_path,
                    tmeta.line,
                    tmeta.col,
                    f"Table '{fq}' does not have ENABLE ROW LEVEL SECURITY enabled.",
                    tmeta.snippet,
                )

            # PGRLS-002: Sensitive table missing FORCE ROW LEVEL SECURITY
            if tmeta.sensitive and not tmeta.rls_forced:
                self._emit(
                    findings,
                    "PGRLS-002",
                    tmeta.file_path,
                    tmeta.line,
                    tmeta.col,
                    (
                        f"Sensitive table '{fq}' does not have FORCE ROW LEVEL SECURITY "
                        "enabled (table owner bypass risk)."
                    ),
                    tmeta.snippet,
                )

            # PGRLS-014: Unindexed RLS predicate column
            reported_cols: Set[str] = set()
            for pcol, pfile, pline, pcolno, psnip in tmeta.predicate_columns:
                if pcol not in tmeta.indexed_columns and pcol not in reported_cols:
                    reported_cols.add(pcol)
                    self._emit(
                        findings,
                        "PGRLS-014",
                        pfile,
                        pline,
                        pcolno,
                        (
                            f"RLS predicate column '{pcol}' on table '{fq}' has no supporting "
                            "leading index, risking sequential scan DoS."
                        ),
                        psnip,
                    )

            # PGRLS-020: Missing DELETE policy or conflicting RESTRICTIVE without PERMISSIVE
            if tmeta.restrictive_count > 0 and tmeta.permissive_count == 0:
                self._emit(
                    findings,
                    "PGRLS-020",
                    tmeta.file_path,
                    tmeta.line,
                    tmeta.col,
                    (
                        f"Table '{fq}' defines {tmeta.restrictive_count} RESTRICTIVE policy(ies) "
                        "without any PERMISSIVE policy, blocking all authorized access."
                    ),
                    tmeta.snippet,
                )
            elif (
                tmeta.policy_actions
                and "ALL" not in tmeta.policy_actions
                and "DELETE" not in tmeta.policy_actions
                and ("INSERT" in tmeta.policy_actions or "UPDATE" in tmeta.policy_actions)
            ):
                self._emit(
                    findings,
                    "PGRLS-020",
                    tmeta.file_path,
                    tmeta.line,
                    tmeta.col,
                    (
                        f"Table '{fq}' defines policies for {sorted(tmeta.policy_actions)} "
                        "but omits an explicit FOR DELETE policy."
                    ),
                    tmeta.snippet,
                )

        # PGRLS-016: SECURITY DEFINER EXECUTE not revoked from PUBLIC
        for fn_fq, fmeta in definer_funcs.items():
            if fn_fq not in revoked_funcs and fmeta.base_name not in revoked_funcs:
                self._emit(
                    findings,
                    "PGRLS-016",
                    fmeta.file_path,
                    fmeta.line,
                    fmeta.col,
                    (
                        f"SECURITY DEFINER function '{fn_fq}' does not revoke EXECUTE "
                        "from PUBLIC (PostgreSQL grants EXECUTE to PUBLIC by default)."
                    ),
                    fmeta.snippet,
                )

        # PGRLS-018: Realtime publication table without RLS
        for rt_fq, rt_file, rt_line, rt_col, rt_snip in realtime_tables:
            if rt_fq not in rls_enabled_tables:
                self._emit(
                    findings,
                    "PGRLS-018",
                    rt_file,
                    rt_line,
                    rt_col,
                    (
                        f"Table '{rt_fq}' is published to supabase_realtime without "
                        "ENABLE ROW LEVEL SECURITY."
                    ),
                    rt_snip,
                )

        findings.sort(
            key=lambda f: (
                -SEVERITY_ORDER.get(f.severity, 0),
                f.file_path,
                f.line,
                f.rule_id,
            )
        )
        return findings
