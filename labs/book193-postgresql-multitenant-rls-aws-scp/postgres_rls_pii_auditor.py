#!/usr/bin/env python3
"""
PostgreSQL Multi-Tenant RLS & PII Vault Security Auditor (LS-109 / tool_229).

Zero-dependency Python 3.11+ deterministic static & catalog configuration auditor
implementing 20 security rules (PGRLS-001 through PGRLS-020) for PostgreSQL 15+,
PgBouncer transaction pooling, KMS/Vault envelope encryption, and pgAudit.

Aligned with:
  - Product SKU: LS-109 (PostgresRLSAndPIIVaultGuard Pro)
  - Enterprise Suite: LS-100 ($699)
  - Tool Registry: tool_229
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "PostgresRLSAndPIIVaultGuard Pro"
TOOL_SKU = "LS-109"
TOOL_ID = "tool_229"

TENANT_COLUMN_NAMES = frozenset(
    {
        "tenant_id",
        "org_id",
        "organization_id",
        "account_id",
        "workspace_id",
        "customer_tenant_id",
    }
)

PII_COLUMN_PATTERNS = (
    re.compile(r"(^|_)(ssn|social_security(_number)?)(_|$)", re.IGNORECASE),
    re.compile(r"(^|_)(pan|card_number|credit_card|cc_num)(_|$)", re.IGNORECASE),
    re.compile(r"(^|_)(dob|date_of_birth|birth_date)(_|$)", re.IGNORECASE),
    re.compile(r"(^|_)(email|email_address)(_|$)", re.IGNORECASE),
    re.compile(r"(^|_)(phone|phone_number|mobile_number)(_|$)", re.IGNORECASE),
    re.compile(r"(^|_)(passport|national_id|tax_id|tin|iban|routing_number)(_|$)", re.IGNORECASE),
)

ENCRYPTED_SUFFIXES = ("_enc", "_encrypted", "_ciphertext", "_ct", "_vault_ref", "_token")

WEAK_CIPHERS = frozenset(
    {
        "aes-128-ecb",
        "aes-192-ecb",
        "aes-256-ecb",
        "aes_ecb",
        "ecb",
        "des",
        "3des",
        "des-ede3",
        "rc4",
        "arcfour",
        "blowfish",
        "bf",
        "md5",
        "sha1",
    }
)

WEAK_AUTH_METHODS = frozenset({"trust", "password", "md5", "ident"})

WEAK_SSLMODES = frozenset({"disable", "allow", "prefer", "require", "verify-ca"})

ALWAYS_TRUE_PATTERNS = (
    re.compile(r"^\s*\(?\s*true\s*\)?\s*$", re.IGNORECASE),
    re.compile(r"^\s*\(?\s*1\s*=\s*1\s*\)?\s*$", re.IGNORECASE),
    re.compile(r"^\s*\(?\s*not\s+false\s*\)?\s*$", re.IGNORECASE),
    re.compile(r"^\s*\(?\s*'([^']+)'\s*=\s*'\1'\s*\)?\s*$", re.IGNORECASE),
    re.compile(r"\bor\s+true\b", re.IGNORECASE),
    re.compile(r"\bor\s+1\s*=\s*1\b", re.IGNORECASE),
)

RULES: dict[str, dict[str, Any]] = {
    "PGRLS-001": {
        "id": "PGRLS-001",
        "severity": "CRITICAL",
        "title": "Tenant table missing ENABLE ROW LEVEL SECURITY",
        "cwe": "CWE-284",
        "compliance": ["SOC2-CC6.1", "ISO27001-A.8.3", "HIPAA-164.312(a)(1)", "GDPR-Art.32"],
        "remediation": "Run `ALTER TABLE <schema>.<table> ENABLE ROW LEVEL SECURITY;` on every multi-tenant table.",
    },
    "PGRLS-002": {
        "id": "PGRLS-002",
        "severity": "HIGH",
        "title": "Tenant table missing FORCE ROW LEVEL SECURITY",
        "cwe": "CWE-269",
        "compliance": ["SOC2-CC6.1", "ISO27001-A.8.2", "PCI-DSS-4.0-7.2"],
        "remediation": "Run `ALTER TABLE <schema>.<table> FORCE ROW LEVEL SECURITY;` so even table owners are constrained by RLS policies.",
    },
    "PGRLS-003": {
        "id": "PGRLS-003",
        "severity": "HIGH",
        "title": "RLS policy missing WITH CHECK write guard",
        "cwe": "CWE-863",
        "compliance": ["SOC2-CC6.1", "ISO27001-A.8.3", "PCI-DSS-4.0-7.2.2"],
        "remediation": "Add an explicit `WITH CHECK (...)` clause matching the tenant boundary on all ALL/INSERT/UPDATE RLS policies.",
    },
    "PGRLS-004": {
        "id": "PGRLS-004",
        "severity": "CRITICAL",
        "title": "Always-true permissive RLS predicate detected",
        "cwe": "CWE-863",
        "compliance": ["SOC2-CC6.1", "HIPAA-164.312(a)(1)", "GDPR-Art.32"],
        "remediation": "Replace permissive `USING (true)` or tautological `1=1` predicates with strict tenant-scoped expressions.",
    },
    "PGRLS-005": {
        "id": "PGRLS-005",
        "severity": "CRITICAL",
        "title": "Unsafe current_setting() tenant GUC without fail-closed NULL/empty guard",
        "cwe": "CWE-636",
        "compliance": ["SOC2-CC6.1", "ISO27001-A.8.3", "GDPR-Art.32"],
        "remediation": "Use `NULLIF(current_setting('app.tenant_id', true), '')::uuid` so unset or empty session GUCs fail closed to NULL.",
    },
    "PGRLS-006": {
        "id": "PGRLS-006",
        "severity": "CRITICAL",
        "title": "Application runtime role granted BYPASSRLS or SUPERUSER",
        "cwe": "CWE-250",
        "compliance": ["SOC2-CC6.3", "ISO27001-A.8.2", "PCI-DSS-4.0-7.2.5"],
        "remediation": "Revoke `BYPASSRLS` and `SUPERUSER` from all application runtime roles via `ALTER ROLE <role> NOBYPASSRLS NOSUPERUSER;`.",
    },
    "PGRLS-007": {
        "id": "PGRLS-007",
        "severity": "HIGH",
        "title": "Table owner used as application runtime role",
        "cwe": "CWE-250",
        "compliance": ["SOC2-CC6.3", "ISO27001-A.8.2", "PCI-DSS-4.0-7.2.1"],
        "remediation": "Separate schema migration/owner roles (e.g., `db_migrator`) from least-privilege application DML roles (`app_runtime`).",
    },
    "PGRLS-008": {
        "id": "PGRLS-008",
        "severity": "HIGH",
        "title": "SECURITY DEFINER function missing pinned SET search_path",
        "cwe": "CWE-426",
        "compliance": ["SOC2-CC6.1", "ISO27001-A.8.28", "PCI-DSS-4.0-6.2.4"],
        "remediation": "Pin `SET search_path = pg_catalog, pg_temp` (or explicit trusted schema excluding `public`) on every `SECURITY DEFINER` function.",
    },
    "PGRLS-009": {
        "id": "PGRLS-009",
        "severity": "CRITICAL",
        "title": "PgBouncer transaction pooling GUC leakage risk",
        "cwe": "CWE-200",
        "compliance": ["SOC2-CC6.1", "HIPAA-164.312(a)(1)", "GDPR-Art.32"],
        "remediation": "Always set tenant context with transaction-scoped `SET LOCAL app.tenant_id = ...` and configure `server_reset_query = DISCARD ALL` with strict pool isolation.",
    },
    "PGRLS-010": {
        "id": "PGRLS-010",
        "severity": "HIGH",
        "title": "View over tenant table missing security_invoker = true (PostgreSQL 15+)",
        "cwe": "CWE-269",
        "compliance": ["SOC2-CC6.1", "ISO27001-A.8.3", "GDPR-Art.32"],
        "remediation": "Recreate or alter views with `WITH (security_invoker = true)` so RLS evaluates against the calling role rather than the view owner.",
    },
    "PGRLS-011": {
        "id": "PGRLS-011",
        "severity": "MEDIUM",
        "title": "Materialized view caches multi-tenant data without tenant isolation",
        "cwe": "CWE-200",
        "compliance": ["SOC2-CC6.1", "ISO27001-A.8.3", "HIPAA-164.312(a)(1)"],
        "remediation": "Partition materialized views per tenant, wrap them behind RLS-enforced tables, or restrict access to internal aggregation roles.",
    },
    "PGRLS-012": {
        "id": "PGRLS-012",
        "severity": "CRITICAL",
        "title": "Plaintext PII column lacking Vault/KMS envelope encryption",
        "cwe": "CWE-312",
        "compliance": ["PCI-DSS-4.0-3.5", "HIPAA-164.312(a)(2)(iv)", "GDPR-Art.32", "ISO27001-A.8.24"],
        "remediation": "Encrypt sensitive PII columns using per-tenant KMS/Vault envelope encryption (AES-256-GCM) with ciphertext stored in `bytea`.",
    },
    "PGRLS-013": {
        "id": "PGRLS-013",
        "severity": "HIGH",
        "title": "Weak or deprecated cryptographic cipher or auth algorithm",
        "cwe": "CWE-327",
        "compliance": ["PCI-DSS-4.0-3.5.1", "ISO27001-A.8.24", "SOC2-CC6.7"],
        "remediation": "Replace ECB/DES/3DES/RC4/MD5 with authenticated encryption (`AES-256-GCM` or `ChaCha20-Poly1305`) and `scram-sha-256`.",
    },
    "PGRLS-014": {
        "id": "PGRLS-014",
        "severity": "MEDIUM",
        "title": "Missing or overdue KMS envelope key rotation (> 365 days)",
        "cwe": "CWE-324",
        "compliance": ["PCI-DSS-4.0-3.6.1", "ISO27001-A.8.24", "SOC2-CC6.1"],
        "remediation": "Enable automated KMS/Vault CMK and DEK rotation with a maximum cryptoperiod of 365 days (90–180 days recommended).",
    },
    "PGRLS-015": {
        "id": "PGRLS-015",
        "severity": "HIGH",
        "title": "Database transport permits non-TLS or sslmode weaker than verify-full",
        "cwe": "CWE-319",
        "compliance": ["PCI-DSS-4.0-4.2.1", "HIPAA-164.312(e)(1)", "SOC2-CC6.7"],
        "remediation": "Enforce `hostssl` in `pg_hba.conf`, require TLS 1.3, and set client connection strings to `sslmode=verify-full`.",
    },
    "PGRLS-016": {
        "id": "PGRLS-016",
        "severity": "HIGH",
        "title": "password_encryption is not set to scram-sha-256",
        "cwe": "CWE-916",
        "compliance": ["PCI-DSS-4.0-8.3.2", "ISO27001-A.8.5", "SOC2-CC6.1"],
        "remediation": "Set `password_encryption = 'scram-sha-256'` in `postgresql.conf`, update `pg_hba.conf`, and rotate legacy MD5 credentials.",
    },
    "PGRLS-017": {
        "id": "PGRLS-017",
        "severity": "MEDIUM",
        "title": "pgAudit extension disabled or missing DDL/ROLE/READ coverage for PII",
        "cwe": "CWE-778",
        "compliance": ["SOC2-CC7.2", "PCI-DSS-4.0-10.2", "HIPAA-164.312(b)", "ISO27001-A.8.15"],
        "remediation": "Load `pgaudit` in `shared_preload_libraries` and configure `pgaudit.log = 'ddl, role, read, write'` on PII schemas.",
    },
    "PGRLS-018": {
        "id": "PGRLS-018",
        "severity": "MEDIUM",
        "title": "Public schema CREATE privilege not revoked from PUBLIC",
        "cwe": "CWE-732",
        "compliance": ["SOC2-CC6.1", "ISO27001-A.8.3", "CIS-PG-3.1"],
        "remediation": "Run `REVOKE CREATE ON SCHEMA public FROM PUBLIC;` (default in PG 15+, must be verified on upgraded clusters).",
    },
    "PGRLS-019": {
        "id": "PGRLS-019",
        "severity": "HIGH",
        "title": "Logical replication slot or dump role permits unrestricted tenant PII export",
        "cwe": "CWE-200",
        "compliance": ["SOC2-CC6.7", "GDPR-Art.32", "HIPAA-164.312(e)(1)"],
        "remediation": "Restrict `REPLICATION` roles, use PG 15+ publication column lists and row filters excluding PII, and encrypt logical backups per tenant.",
    },
    "PGRLS-020": {
        "id": "PGRLS-020",
        "severity": "MEDIUM",
        "title": "Cross-tenant FK oracle, non-LEAKPROOF helper, or missing composite tenant_id index",
        "cwe": "CWE-209",
        "compliance": ["SOC2-CC6.1", "ISO27001-A.8.3", "GDPR-Art.32"],
        "remediation": "Use composite foreign keys `(tenant_id, ref_id)`, mark RLS predicate functions `LEAKPROOF` where safe, and lead indexes with `tenant_id`.",
    },
}


@dataclass(frozen=True)
class Finding:
    """Deterministic security audit finding."""

    rule_id: str
    severity: str
    title: str
    resource: str
    detail: str
    remediation: str
    compliance: list[str] = field(default_factory=list)
    cwe: str = ""
    source: str = "postgres_rls_pii_auditor"
    tool_ref: str = f"{TOOL_SKU}/{TOOL_ID}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _make_finding(rule_id: str, resource: str, detail: str) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=meta["severity"],
        title=meta["title"],
        resource=resource,
        detail=detail,
        remediation=meta["remediation"],
        compliance=list(meta["compliance"]),
        cwe=meta["cwe"],
    )


def _is_pii_column_name(col_name: str) -> bool:
    return any(pat.search(col_name) for pat in PII_COLUMN_PATTERNS)


def _is_always_true_expr(expr: str | None) -> bool:
    if not expr:
        return False
    cleaned = " ".join(expr.strip().split())
    return any(pat.search(cleaned) for pat in ALWAYS_TRUE_PATTERNS)


def _has_unsafe_current_setting(expr: str | None) -> bool:
    """Detect current_setting('app.tenant_id'...) without fail-closed NULLIF(..., '')."""
    if not expr:
        return False
    normalized = " ".join(expr.strip().split())
    # Look for any current_setting call referencing tenant/org/account/workspace context
    cs_matches = list(
        re.finditer(
            r"current_setting\s*\(\s*'([^']+)'(?:\s*,\s*(true|false))?\s*\)",
            normalized,
            re.IGNORECASE,
        )
    )
    if not cs_matches:
        return False

    for m in cs_matches:
        guc_name = m.group(1).lower()
        missing_ok = (m.group(2) or "").lower()
        # Only enforce strict fail-closed guard on tenant/org/workspace/account GUCs
        if not any(tok in guc_name for tok in ("tenant", "org", "account", "workspace")):
            continue

        start = m.start()
        end = m.end()
        prefix = normalized[max(0, start - 32) : start]
        suffix = normalized[end : min(len(normalized), end + 40)]

        # Safe fail-closed pattern: NULLIF(current_setting('app.tenant_id', true), '')
        has_nullif_prefix = bool(re.search(r"nullif\s*\(\s*(?:trim\s*\(\s*)?$", prefix, re.IGNORECASE))
        has_empty_guard_suffix = bool(re.search(r"^\s*\)?\s*,\s*''\s*\)", suffix))
        # Also accept explicit non-empty check: current_setting(..., true) <> '' AND ...
        has_explicit_nonempty = bool(
            re.search(
                r"current_setting\s*\(\s*'"
                + re.escape(guc_name)
                + r"'\s*,\s*true\s*\)\s*(<>|!=)\s*''",
                normalized,
                re.IGNORECASE,
            )
        )
        # Missing_ok must be true if wrapped in NULLIF, otherwise bare current_setting without NULLIF fails
        if missing_ok == "true" and ((has_nullif_prefix and has_empty_guard_suffix) or has_explicit_nonempty):
            continue
        return True
    return False


def _split_top_level_commas(text: str) -> list[str]:
    """Split SQL table body into column/constraint clauses respecting nested parentheses."""
    clauses: list[str] = []
    buf: list[str] = []
    depth = 0
    in_quote = False
    for ch in text:
        if ch == "'":
            in_quote = not in_quote
            buf.append(ch)
        elif not in_quote and ch == "(":
            depth += 1
            buf.append(ch)
        elif not in_quote and ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif not in_quote and depth == 0 and ch == ",":
            clause = "".join(buf).strip()
            if clause:
                clauses.append(clause)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        clauses.append(tail)
    return clauses


def _strip_sql_comments(sql_text: str) -> str:
    # Remove block comments /* ... */ while preserving hint tags like -- vault:kms
    no_block = re.sub(r"/\*.*?\*/", " ", sql_text, flags=re.DOTALL)
    lines = []
    for line in no_block.splitlines():
        if "--" in line:
            code_part, comment_part = line.split("--", 1)
            if "vault:" in comment_part.lower() or "kms:" in comment_part.lower():
                # Move vault hint before trailing comma so comma-splitting keeps hint with its column
                stripped = code_part.rstrip()
                if stripped.endswith(","):
                    line = f"{stripped[:-1]} /*{comment_part.strip()}*/,"
                else:
                    line = f"{stripped} /*{comment_part.strip()}*/"
            else:
                line = code_part
        lines.append(line)
    return "\n".join(lines)


def parse_sql_ddl_to_snapshot(sql_text: str) -> dict[str, Any]:
    """Parse raw PostgreSQL DDL / configuration SQL into an auditable snapshot dict."""
    snapshot: dict[str, Any] = {
        "tables": [],
        "policies": [],
        "roles": [],
        "functions": [],
        "views": [],
        "materialized_views": [],
        "indexes": [],
        "pgbouncer": {},
        "kms": {},
        "encryption": {},
        "transport": {},
        "pg_hba": [],
        "server_settings": {},
        "pgaudit": {},
        "schemas": {},
        "replication": {},
        "sql_statements": [],
    }

    cleaned = _strip_sql_comments(sql_text)
    tables_by_name: dict[str, dict[str, Any]] = {}
    roles_by_name: dict[str, dict[str, Any]] = {}

    def _norm_name(raw: str) -> str:
        name = raw.strip().strip('"').lower()
        return name if "." in name else f"public.{name}"

    def _ensure_table(name: str) -> dict[str, Any]:
        norm = _norm_name(name)
        if norm not in tables_by_name:
            tables_by_name[norm] = {
                "name": norm,
                "is_tenant_table": False,
                "tenant_column": None,
                "rls_enabled": False,
                "rls_forced": False,
                "owner": None,
                "columns": [],
                "foreign_keys": [],
            }
        return tables_by_name[norm]

    def _ensure_role(name: str) -> dict[str, Any]:
        norm = name.strip().strip('"').lower()
        if norm not in roles_by_name:
            roles_by_name[norm] = {
                "name": norm,
                "is_app_role": any(
                    tok in norm for tok in ("app", "api", "service", "web", "worker", "runtime")
                ),
                "bypassrls": False,
                "superuser": False,
                "replication": False,
            }
        return roles_by_name[norm]

    # Split statements by semicolon
    statements = [s.strip() for s in cleaned.split(";") if s.strip()]
    snapshot["sql_statements"] = statements

    for stmt in statements:
        # 1. CREATE TABLE
        m_tbl = re.match(
            r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_.\"]+)\s*\((.*)\)",
            stmt,
            re.IGNORECASE | re.DOTALL,
        )
        if m_tbl:
            tbl = _ensure_table(m_tbl.group(1))
            body = m_tbl.group(2)
            # Parse top-level comma-separated clauses (works for both single-line and multi-line DDL)
            for raw_line in _split_top_level_commas(body):
                line = " ".join(raw_line.strip().split())
                if not line:
                    continue
                upper_line = line.upper()
                # Table-level FOREIGN KEY
                m_fk = re.search(
                    r"FOREIGN\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+([a-zA-Z0-9_.\"]+)\s*(?:\(([^)]+)\))?",
                    line,
                    re.IGNORECASE,
                )
                if m_fk:
                    fk_cols = [c.strip().strip('"').lower() for c in m_fk.group(1).split(",")]
                    ref_tbl = _norm_name(m_fk.group(2))
                    ref_cols = (
                        [c.strip().strip('"').lower() for c in m_fk.group(3).split(",")]
                        if m_fk.group(3)
                        else []
                    )
                    tbl["foreign_keys"].append(
                        {"columns": fk_cols, "ref_table": ref_tbl, "ref_columns": ref_cols}
                    )
                    continue
                if upper_line.startswith(("PRIMARY KEY", "UNIQUE", "CHECK", "CONSTRAINT", "EXCLUDE")):
                    continue

                m_col = re.match(r"\"?([a-zA-Z_][a-zA-Z0-9_]*)\"?\s+([a-zA-Z0-9_()\s]+)", line)
                if not m_col:
                    continue
                col_name = m_col.group(1).lower()
                col_rest = line[m_col.end(1) :].strip()
                col_type = col_rest.split()[0].lower() if col_rest else ""
                is_pii = _is_pii_column_name(col_name)
                has_vault_tag = bool(re.search(r"vault:kms|kms:envelope", line, re.IGNORECASE))
                is_enc = has_vault_tag or (
                    col_type == "bytea" and col_name.endswith(ENCRYPTED_SUFFIXES)
                )
                tbl["columns"].append(
                    {
                        "name": col_name,
                        "type": col_type,
                        "is_pii": is_pii,
                        "encrypted": is_enc,
                        "kms_key_id": "kms-envelope" if is_enc else None,
                    }
                )
                if col_name in TENANT_COLUMN_NAMES:
                    tbl["is_tenant_table"] = True
                    if tbl["tenant_column"] is None or col_name == "tenant_id":
                        tbl["tenant_column"] = col_name

                # Inline REFERENCES
                m_inline_fk = re.search(
                    r"REFERENCES\s+([a-zA-Z0-9_.\"]+)\s*(?:\(([^)]+)\))?",
                    col_rest,
                    re.IGNORECASE,
                )
                if m_inline_fk:
                    ref_tbl = _norm_name(m_inline_fk.group(1))
                    ref_cols = (
                        [c.strip().strip('"').lower() for c in m_inline_fk.group(2).split(",")]
                        if m_inline_fk.group(2)
                        else []
                    )
                    tbl["foreign_keys"].append(
                        {"columns": [col_name], "ref_table": ref_tbl, "ref_columns": ref_cols}
                    )
            continue

        # 2. ALTER TABLE ... ENABLE/FORCE RLS / OWNER TO
        m_alt = re.match(
            r"ALTER\s+TABLE\s+(?:ONLY\s+)?([a-zA-Z0-9_.\"]+)\s+(.*)",
            stmt,
            re.IGNORECASE | re.DOTALL,
        )
        if m_alt:
            tbl = _ensure_table(m_alt.group(1))
            action = m_alt.group(2)
            if re.search(r"ENABLE\s+ROW\s+LEVEL\s+SECURITY", action, re.IGNORECASE):
                tbl["rls_enabled"] = True
            if re.search(r"FORCE\s+ROW\s+LEVEL\s+SECURITY", action, re.IGNORECASE):
                tbl["rls_forced"] = True
            m_own = re.search(r"OWNER\s+TO\s+([a-zA-Z0-9_.\"]+)", action, re.IGNORECASE)
            if m_own:
                tbl["owner"] = m_own.group(1).strip().strip('"').lower()
            continue

        # 3. CREATE POLICY
        m_pol = re.match(
            r"CREATE\s+POLICY\s+([a-zA-Z0-9_\"]+)\s+ON\s+([a-zA-Z0-9_.\"]+)(.*)",
            stmt,
            re.IGNORECASE | re.DOTALL,
        )
        if m_pol:
            pol_name = m_pol.group(1).strip().strip('"').lower()
            tbl_name = _norm_name(m_pol.group(2))
            rest = m_pol.group(3)
            permissive = not bool(re.search(r"\bAS\s+RESTRICTIVE\b", rest, re.IGNORECASE))
            m_cmd = re.search(r"\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b", rest, re.IGNORECASE)
            cmd = m_cmd.group(1).upper() if m_cmd else "ALL"
            using_expr = None
            check_expr = None
            m_using = re.search(
                r"\bUSING\s*\((.*?)\)(?=\s+WITH\s+CHECK|\s*$)",
                rest,
                re.IGNORECASE | re.DOTALL,
            )
            if m_using:
                using_expr = m_using.group(1).strip()
            m_check = re.search(
                r"\bWITH\s+CHECK\s*\((.*)\)\s*$",
                rest,
                re.IGNORECASE | re.DOTALL,
            )
            if m_check:
                check_expr = m_check.group(1).strip()
            snapshot["policies"].append(
                {
                    "name": pol_name,
                    "table": tbl_name,
                    "permissive": permissive,
                    "command": cmd,
                    "using": using_expr,
                    "with_check": check_expr,
                }
            )
            continue

        # 4. CREATE/ALTER ROLE
        m_role = re.match(
            r"(?:CREATE|ALTER)\s+(?:ROLE|USER)\s+([a-zA-Z0-9_\"]+)(.*)",
            stmt,
            re.IGNORECASE | re.DOTALL,
        )
        if m_role:
            role = _ensure_role(m_role.group(1))
            opts = m_role.group(2)
            if re.search(r"\bBYPASSRLS\b", opts, re.IGNORECASE) and not re.search(
                r"\bNOBYPASSRLS\b", opts, re.IGNORECASE
            ):
                role["bypassrls"] = True
            if re.search(r"\bSUPERUSER\b", opts, re.IGNORECASE) and not re.search(
                r"\bNOSUPERUSER\b", opts, re.IGNORECASE
            ):
                role["superuser"] = True
            if re.search(r"\bREPLICATION\b", opts, re.IGNORECASE) and not re.search(
                r"\bNOREPLICATION\b", opts, re.IGNORECASE
            ):
                role["replication"] = True
            continue

        # 5. CREATE FUNCTION
        m_fn = re.match(
            r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_.\"]+)\s*\(",
            stmt,
            re.IGNORECASE,
        )
        if m_fn:
            fn_name = _norm_name(m_fn.group(1))
            sec_def = bool(re.search(r"\bSECURITY\s+DEFINER\b", stmt, re.IGNORECASE))
            m_sp = re.search(r"\bSET\s+search_path\s*(?:=|TO)\s*([^\n]+)", stmt, re.IGNORECASE)
            sp = m_sp.group(1).strip().split()[0] if m_sp else None
            if m_sp:
                # capture full comma-separated search_path list up to AS / $$ / LANGUAGE
                sp_raw = re.split(r"\b(?:AS|LANGUAGE|SECURITY|COST|ROWS)\b|\$\$", m_sp.group(1), flags=re.IGNORECASE)[0]
                sp = sp_raw.strip().strip("'\"")
            leakproof = bool(re.search(r"\bLEAKPROOF\b", stmt, re.IGNORECASE)) and not bool(
                re.search(r"\bNOT\s+LEAKPROOF\b", stmt, re.IGNORECASE)
            )
            snapshot["functions"].append(
                {
                    "name": fn_name,
                    "security_definer": sec_def,
                    "search_path": sp,
                    "leakproof": leakproof,
                    "used_in_rls": bool(re.search(r"tenant|rls|org", fn_name, re.IGNORECASE)),
                }
            )
            continue

        # 6. CREATE VIEW
        m_view = re.match(
            r"CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+([a-zA-Z0-9_.\"]+)(.*?)\bAS\b(.*)",
            stmt,
            re.IGNORECASE | re.DOTALL,
        )
        if m_view:
            v_name = _norm_name(m_view.group(1))
            v_opts = m_view.group(2)
            v_query = m_view.group(3)
            sec_inv = bool(
                re.search(r"security_invoker\s*=\s*(true|on|1)", v_opts, re.IGNORECASE)
            )
            refs = [
                _norm_name(r)
                for r in re.findall(r"\b(?:FROM|JOIN)\s+([a-zA-Z0-9_.\"]+)", v_query, re.IGNORECASE)
            ]
            snapshot["views"].append(
                {
                    "name": v_name,
                    "security_invoker": sec_inv,
                    "referenced_tables": refs,
                }
            )
            continue

        # 7. CREATE MATERIALIZED VIEW
        m_mv = re.match(
            r"CREATE\s+MATERIALIZED\s+VIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_.\"]+)(.*?)\bAS\b(.*)",
            stmt,
            re.IGNORECASE | re.DOTALL,
        )
        if m_mv:
            mv_name = _norm_name(m_mv.group(1))
            mv_query = m_mv.group(3)
            refs = [
                _norm_name(r)
                for r in re.findall(r"\b(?:FROM|JOIN)\s+([a-zA-Z0-9_.\"]+)", mv_query, re.IGNORECASE)
            ]
            snapshot["materialized_views"].append(
                {
                    "name": mv_name,
                    "referenced_tables": refs,
                    "per_tenant_isolated": False,
                }
            )
            continue

        # 8. CREATE INDEX
        m_idx = re.match(
            r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_\"]+)\s+ON\s+([a-zA-Z0-9_.\"]+)\s*(?:USING\s+\w+\s*)?\(([^)]+)\)",
            stmt,
            re.IGNORECASE,
        )
        if m_idx:
            idx_cols = [c.strip().split()[0].strip('"').lower() for c in m_idx.group(3).split(",")]
            snapshot["indexes"].append(
                {
                    "name": m_idx.group(1).strip().strip('"').lower(),
                    "table": _norm_name(m_idx.group(2)),
                    "columns": idx_cols,
                }
            )
            continue

        # 9. REVOKE CREATE ON SCHEMA public FROM PUBLIC
        if re.search(
            r"REVOKE\s+(?:ALL|CREATE)\s+ON\s+SCHEMA\s+public\s+FROM\s+PUBLIC",
            stmt,
            re.IGNORECASE,
        ):
            snapshot["schemas"]["public_create_revoked"] = True
            continue

        # 10. CREATE EXTENSION pgaudit
        if re.search(r"CREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?\"?pgaudit\"?", stmt, re.IGNORECASE):
            snapshot["pgaudit"]["enabled"] = True
            continue

        # 11. ALTER SYSTEM / SET configuration
        m_pw = re.search(r"password_encryption\s*=\s*'?([a-zA-Z0-9_-]+)'?", stmt, re.IGNORECASE)
        if m_pw:
            snapshot["server_settings"]["password_encryption"] = m_pw.group(1).lower()
            continue

        m_pga = re.search(r"pgaudit\.log\s*=\s*'([^']+)'", stmt, re.IGNORECASE)
        if m_pga:
            snapshot["pgaudit"]["enabled"] = True
            snapshot["pgaudit"]["log"] = [x.strip().lower() for x in m_pga.group(1).split(",")]
            continue

        # 12. CREATE PUBLICATION
        m_pub = re.match(
            r"CREATE\s+PUBLICATION\s+([a-zA-Z0-9_\"]+)\s+(.*)",
            stmt,
            re.IGNORECASE | re.DOTALL,
        )
        if m_pub:
            pub_body = m_pub.group(2)
            for_all = bool(re.search(r"\bFOR\s+ALL\s+TABLES\b", pub_body, re.IGNORECASE))
            has_row_filter = bool(re.search(r"\bWHERE\s*\(", pub_body, re.IGNORECASE))
            snapshot["replication"].setdefault("publications", []).append(
                {
                    "name": m_pub.group(1).strip().strip('"').lower(),
                    "for_all_tables": for_all,
                    "has_row_filter": has_row_filter,
                    "excludes_pii_columns": not for_all and "(" in pub_body,
                }
            )
            continue

        # 13. Detect session-level SET app.tenant_id vs SET LOCAL app.tenant_id
        if re.match(r"SET\s+(?!LOCAL\b)app\.[a-zA-Z0-9_]*tenant", stmt, re.IGNORECASE):
            snapshot["pgbouncer"]["uses_session_set"] = True

    snapshot["tables"] = list(tables_by_name.values())
    snapshot["roles"] = list(roles_by_name.values())
    return snapshot


def audit_postgres_snapshot(snapshot: dict[str, Any]) -> list[Finding]:
    """Run all 20 deterministic PostgreSQL RLS & PII Vault rules (PGRLS-001..020)."""
    findings: list[Finding] = []

    tables: list[dict[str, Any]] = snapshot.get("tables", [])
    policies: list[dict[str, Any]] = snapshot.get("policies", [])
    roles: list[dict[str, Any]] = snapshot.get("roles", [])
    functions: list[dict[str, Any]] = snapshot.get("functions", [])
    views: list[dict[str, Any]] = snapshot.get("views", [])
    materialized_views: list[dict[str, Any]] = snapshot.get("materialized_views", [])
    indexes: list[dict[str, Any]] = snapshot.get("indexes", [])
    pgbouncer: dict[str, Any] = snapshot.get("pgbouncer", {})
    kms: dict[str, Any] = snapshot.get("kms", {})
    encryption: dict[str, Any] = snapshot.get("encryption", {})
    transport: dict[str, Any] = snapshot.get("transport", {})
    pg_hba: list[dict[str, Any]] = snapshot.get("pg_hba", [])
    server_settings: dict[str, Any] = snapshot.get("server_settings", {})
    pgaudit: dict[str, Any] = snapshot.get("pgaudit", {})
    schemas: dict[str, Any] = snapshot.get("schemas", {})
    replication: dict[str, Any] = snapshot.get("replication", {})

    tenant_table_names: set[str] = set()
    pii_table_names: set[str] = set()
    app_role_names: set[str] = set()

    for role in roles:
        r_name = str(role.get("name", "")).lower()
        if role.get("is_app_role", False):
            app_role_names.add(r_name)

    # Index lookup by table
    indexes_by_table: dict[str, list[list[str]]] = {}
    for idx in indexes:
        t_name = str(idx.get("table", "")).lower()
        cols = [str(c).lower() for c in idx.get("columns", [])]
        indexes_by_table.setdefault(t_name, []).append(cols)

    # ---- PGRLS-001, PGRLS-002, PGRLS-007, PGRLS-012 ----
    for tbl in tables:
        t_name = str(tbl.get("name", "unknown")).lower()
        cols = tbl.get("columns", [])
        col_names = [str(c.get("name", "")).lower() for c in cols]
        tenant_col = tbl.get("tenant_column")
        if not tenant_col:
            for c_name in col_names:
                if c_name in TENANT_COLUMN_NAMES:
                    tenant_col = c_name
                    break
        is_tenant = bool(tbl.get("is_tenant_table", False) or tenant_col is not None)
        if is_tenant:
            tenant_table_names.add(t_name)

            # PGRLS-001: Missing ENABLE ROW LEVEL SECURITY
            if not tbl.get("rls_enabled", False):
                findings.append(
                    _make_finding(
                        "PGRLS-001",
                        t_name,
                        f"Multi-tenant table '{t_name}' does not have ENABLE ROW LEVEL SECURITY activated.",
                    )
                )

            # PGRLS-002: Missing FORCE ROW LEVEL SECURITY
            if not tbl.get("rls_forced", False):
                findings.append(
                    _make_finding(
                        "PGRLS-002",
                        t_name,
                        f"Multi-tenant table '{t_name}' does not enforce FORCE ROW LEVEL SECURITY for table owners.",
                    )
                )

        # PGRLS-007: Table owner used as application runtime role
        owner = str(tbl.get("owner") or "").lower()
        if owner and (owner in app_role_names or tbl.get("owner_is_app_role", False)):
            findings.append(
                _make_finding(
                    "PGRLS-007",
                    f"{t_name} (owner={owner})",
                    f"Table '{t_name}' is owned by application runtime role '{owner}', enabling DDL/RLS bypass risk.",
                )
            )

        # PGRLS-012: Plaintext PII columns lacking Vault/KMS envelope encryption
        for col in cols:
            c_name = str(col.get("name", "")).lower()
            is_pii = bool(col.get("is_pii", False) or _is_pii_column_name(c_name))
            if is_pii:
                pii_table_names.add(t_name)
                encrypted = bool(col.get("encrypted", False))
                kms_key = col.get("kms_key_id") or col.get("vault_key_id")
                if not encrypted or not kms_key:
                    findings.append(
                        _make_finding(
                            "PGRLS-012",
                            f"{t_name}.{c_name}",
                            f"PII column '{t_name}.{c_name}' is stored without KMS/Vault envelope encryption.",
                        )
                    )

        # PGRLS-013 (per-column cipher check if specified)
        for col in cols:
            cipher = str(col.get("cipher") or "").strip().lower()
            if cipher and cipher in WEAK_CIPHERS:
                findings.append(
                    _make_finding(
                        "PGRLS-013",
                        f"{t_name}.{col.get('name', 'unknown')}",
                        f"Column uses weak/deprecated encryption cipher '{cipher}'.",
                    )
                )

    # ---- PGRLS-003, PGRLS-004, PGRLS-005 ----
    for pol in policies:
        p_name = str(pol.get("name", "unnamed_policy"))
        t_name = str(pol.get("table", "unknown")).lower()
        resource = f"{t_name}.{p_name}"
        cmd = str(pol.get("command", "ALL")).upper()
        permissive = bool(pol.get("permissive", True))
        using_expr = pol.get("using")
        check_expr = pol.get("with_check")

        # PGRLS-003: Policy missing WITH CHECK write guard
        if cmd in ("ALL", "INSERT", "UPDATE"):
            if not check_expr or not str(check_expr).strip():
                findings.append(
                    _make_finding(
                        "PGRLS-003",
                        resource,
                        f"RLS policy '{p_name}' for '{cmd}' on '{t_name}' omits a WITH CHECK write guard.",
                    )
                )

        # PGRLS-004: Always-true permissive RLS predicate
        if permissive and (_is_always_true_expr(using_expr) or _is_always_true_expr(check_expr)):
            findings.append(
                _make_finding(
                    "PGRLS-004",
                    resource,
                    f"Permissive RLS policy '{p_name}' on '{t_name}' uses an always-true predicate.",
                )
            )

        # PGRLS-005: Unsafe current_setting('app.tenant_id') without fail-closed guard
        if _has_unsafe_current_setting(using_expr) or _has_unsafe_current_setting(check_expr):
            findings.append(
                _make_finding(
                    "PGRLS-005",
                    resource,
                    f"RLS policy '{p_name}' calls current_setting() without a fail-closed NULLIF(..., '') empty-string/NULL guard.",
                )
            )

    # ---- PGRLS-006: Application role granted BYPASSRLS or SUPERUSER ----
    for role in roles:
        r_name = str(role.get("name", "unknown"))
        is_app = bool(role.get("is_app_role", False))
        if is_app and (role.get("bypassrls", False) or role.get("superuser", False)):
            privs = []
            if role.get("bypassrls", False):
                privs.append("BYPASSRLS")
            if role.get("superuser", False):
                privs.append("SUPERUSER")
            findings.append(
                _make_finding(
                    "PGRLS-006",
                    f"role:{r_name}",
                    f"Application runtime role '{r_name}' holds elevated privilege(s): {', '.join(privs)}.",
                )
            )

    # ---- PGRLS-008: SECURITY DEFINER function without pinned SET search_path ----
    for fn in functions:
        fn_name = str(fn.get("name", "unknown"))
        if fn.get("security_definer", False):
            sp = fn.get("search_path")
            if not sp or not str(sp).strip():
                findings.append(
                    _make_finding(
                        "PGRLS-008",
                        f"function:{fn_name}",
                        f"SECURITY DEFINER function '{fn_name}' does not pin SET search_path.",
                    )
                )
            else:
                parts = [p.strip().lower().strip('"') for p in str(sp).split(",") if p.strip()]
                if "public" in parts or "$user" in parts:
                    findings.append(
                        _make_finding(
                            "PGRLS-008",
                            f"function:{fn_name}",
                            f"SECURITY DEFINER function '{fn_name}' search_path ('{sp}') includes mutable schema 'public' or '$user'.",
                        )
                    )

    # ---- PGRLS-009: PgBouncer transaction-mode pooler GUC leakage ----
    if pgbouncer:
        pool_mode = str(pgbouncer.get("pool_mode", "")).lower()
        reset_query = str(pgbouncer.get("server_reset_query", "")).strip().upper()
        uses_session_set = bool(pgbouncer.get("uses_session_set", False))
        uses_set_local = pgbouncer.get("uses_set_local")

        if pool_mode in ("transaction", "statement"):
            reasons = []
            if "DISCARD ALL" not in reset_query and "RESET ALL" not in reset_query:
                reasons.append("missing 'DISCARD ALL' in server_reset_query")
            if uses_session_set or uses_set_local is False:
                reasons.append("uses session-level SET instead of transaction-scoped SET LOCAL")
            if reasons:
                findings.append(
                    _make_finding(
                        "PGRLS-009",
                        f"pgbouncer:{pool_mode}",
                        f"PgBouncer '{pool_mode}' pooler risks cross-tenant GUC leakage: {'; '.join(reasons)}.",
                    )
                )
        elif uses_session_set:
            findings.append(
                _make_finding(
                    "PGRLS-009",
                    "pgbouncer:session_guc",
                    "Application sets tenant context using session-level SET instead of SET LOCAL.",
                )
            )

    # ---- PGRLS-010: Views exposing tenant tables without security_invoker = true ----
    for view in views:
        v_name = str(view.get("name", "unknown"))
        refs = {str(r).lower() for r in view.get("referenced_tables", [])}
        exposes_tenant = bool(view.get("exposes_tenant_data", False) or (refs & tenant_table_names))
        if exposes_tenant and not view.get("security_invoker", False):
            findings.append(
                _make_finding(
                    "PGRLS-010",
                    f"view:{v_name}",
                    f"View '{v_name}' references tenant table(s) without PostgreSQL 15+ security_invoker = true.",
                )
            )

    # ---- PGRLS-011: Materialized views caching multi-tenant data without isolation ----
    for mv in materialized_views:
        mv_name = str(mv.get("name", "unknown"))
        refs = {str(r).lower() for r in mv.get("referenced_tables", [])}
        exposes_tenant = bool(mv.get("exposes_tenant_data", False) or (refs & tenant_table_names))
        if exposes_tenant and not mv.get("per_tenant_isolated", False):
            findings.append(
                _make_finding(
                    "PGRLS-011",
                    f"materialized_view:{mv_name}",
                    f"Materialized view '{mv_name}' caches multi-tenant rows without per-tenant partitioning or isolation.",
                )
            )

    # ---- PGRLS-013: Weak/deprecated cipher or MD5 auth ----
    enc_cipher = str(encryption.get("cipher") or kms.get("cipher") or "").strip().lower()
    if enc_cipher and enc_cipher in WEAK_CIPHERS:
        findings.append(
            _make_finding(
                "PGRLS-013",
                f"encryption:{enc_cipher}",
                f"Vault/PII encryption configuration uses weak cipher '{enc_cipher}'.",
            )
        )
    for hba in pg_hba:
        method = str(hba.get("method", "")).strip().lower()
        if method in WEAK_AUTH_METHODS:
            findings.append(
                _make_finding(
                    "PGRLS-013",
                    f"pg_hba:{hba.get('database', 'all')}:{hba.get('user', 'all')}",
                    f"pg_hba.conf allows weak/deprecated authentication method '{method}'.",
                )
            )

    # ---- PGRLS-014: Missing KMS envelope key rotation (> 365 days or disabled) ----
    if kms:
        rot_enabled = kms.get("rotation_enabled", False)
        rot_days = kms.get("rotation_days")
        if not rot_enabled or rot_days is None or not isinstance(rot_days, (int, float)) or rot_days <= 0 or rot_days > 365:
            findings.append(
                _make_finding(
                    "PGRLS-014",
                    f"kms:{kms.get('key_id', 'default')}",
                    f"KMS envelope key rotation is disabled or exceeds 365 days (rotation_enabled={rot_enabled}, rotation_days={rot_days}).",
                )
            )

    # ---- PGRLS-015: Non-TLS pg_hba or sslmode weaker than verify-full ----
    if transport:
        ssl_enabled = transport.get("ssl_enabled", True)
        sslmode = str(transport.get("sslmode", "verify-full")).strip().lower()
        if not ssl_enabled or sslmode in WEAK_SSLMODES:
            findings.append(
                _make_finding(
                    "PGRLS-015",
                    "transport:tls",
                    f"Database transport allows non-TLS or weak sslmode (ssl_enabled={ssl_enabled}, sslmode='{sslmode}').",
                )
            )
    for hba in pg_hba:
        conn_type = str(hba.get("type", "")).strip().lower()
        if conn_type in ("host", "hostnossl"):
            findings.append(
                _make_finding(
                    "PGRLS-015",
                    f"pg_hba:{hba.get('address', '0.0.0.0/0')}",
                    f"pg_hba.conf entry uses '{conn_type}' instead of TLS-enforcing 'hostssl'.",
                )
            )

    # ---- PGRLS-016: password_encryption not set to scram-sha-256 ----
    if "password_encryption" in server_settings:
        pw_enc = str(server_settings.get("password_encryption") or "").strip().lower()
        if pw_enc != "scram-sha-256":
            findings.append(
                _make_finding(
                    "PGRLS-016",
                    "server_settings:password_encryption",
                    f"PostgreSQL password_encryption is '{pw_enc or 'unset'}', expected 'scram-sha-256'.",
                )
            )

    # ---- PGRLS-017: pgAudit extension disabled or missing DDL/ROLE/READ coverage ----
    if pgaudit:
        enabled = bool(pgaudit.get("enabled", False))
        log_classes = {str(x).strip().lower() for x in pgaudit.get("log", [])}
        required = {"ddl", "role", "read"}
        has_all = "all" in log_classes
        missing = sorted(required - log_classes) if not has_all else []
        pii_covered = pgaudit.get("pii_schemas_covered", True)
        if not enabled or missing or not pii_covered:
            findings.append(
                _make_finding(
                    "PGRLS-017",
                    "extension:pgaudit",
                    f"pgAudit coverage incomplete (enabled={enabled}, missing_classes={missing}, pii_schemas_covered={pii_covered}).",
                )
            )

    # ---- PGRLS-018: Public schema CREATE privilege not revoked from PUBLIC ----
    if schemas and not schemas.get("public_create_revoked", False):
        findings.append(
            _make_finding(
                "PGRLS-018",
                "schema:public",
                "CREATE privilege on schema 'public' has not been revoked from PUBLIC.",
            )
        )

    # ---- PGRLS-019: Logical replication slot / dump role unrestricted tenant PII export ----
    if replication:
        if replication.get("unrestricted_pii_export", False):
            findings.append(
                _make_finding(
                    "PGRLS-019",
                    "replication:export",
                    "Logical replication or dump configuration allows unrestricted cross-tenant PII export.",
                )
            )
        for slot in replication.get("slots", []):
            if not slot.get("pii_filtered", False) and (pii_table_names or slot.get("exposes_pii", False)):
                findings.append(
                    _make_finding(
                        "PGRLS-019",
                        f"replication_slot:{slot.get('name', 'unknown')}",
                        f"Logical replication slot '{slot.get('name', 'unknown')}' exports tenant PII without row/column filtering.",
                    )
                )
        for pub in replication.get("publications", []):
            if pub.get("for_all_tables", False) or (
                not pub.get("has_row_filter", False) and not pub.get("excludes_pii_columns", False)
            ):
                findings.append(
                    _make_finding(
                        "PGRLS-019",
                        f"publication:{pub.get('name', 'unknown')}",
                        f"Logical publication '{pub.get('name', 'unknown')}' permits unrestricted tenant/PII replication.",
                    )
                )
    for role in roles:
        if role.get("replication", False) and role.get("unrestricted_dump", False):
            findings.append(
                _make_finding(
                    "PGRLS-019",
                    f"role:{role.get('name', 'unknown')}",
                    f"Role '{role.get('name', 'unknown')}' combines REPLICATION with unrestricted tenant PII dump capability.",
                )
            )

    # ---- PGRLS-020: Cross-tenant FK / LEAKPROOF violation / missing tenant_id composite index ----
    for tbl in tables:
        t_name = str(tbl.get("name", "unknown")).lower()
        if t_name not in tenant_table_names:
            continue
        tenant_col = tbl.get("tenant_column") or "tenant_id"

        # 1. Cross-tenant FK oracle check: FK to another tenant table must include tenant_col
        for fk in tbl.get("foreign_keys", []):
            ref_tbl = str(fk.get("ref_table", "")).lower()
            fk_cols = [str(c).lower() for c in fk.get("columns", [])]
            if ref_tbl in tenant_table_names and tenant_col not in fk_cols:
                findings.append(
                    _make_finding(
                        "PGRLS-020",
                        f"{t_name}->fk->{ref_tbl}",
                        f"Foreign key from '{t_name}' to tenant table '{ref_tbl}' omits '{tenant_col}', creating a cross-tenant existence oracle.",
                    )
                )

        # 2. Missing composite index leading with tenant_col (when index metadata is supplied)
        if indexes or tbl.get("require_tenant_index", False):
            tbl_indexes = indexes_by_table.get(t_name, [])
            has_leading_tenant_idx = any(len(cols) >= 1 and cols[0] == tenant_col for cols in tbl_indexes)
            if not has_leading_tenant_idx:
                findings.append(
                    _make_finding(
                        "PGRLS-020",
                        f"index:{t_name}",
                        f"Tenant table '{t_name}' lacks an index leading with '{tenant_col}', risking sequential-scan timing side channels and poor RLS plans.",
                    )
                )

    # 3. Non-LEAKPROOF RLS helper function
    for fn in functions:
        if fn.get("used_in_rls", False) and not fn.get("leakproof", True):
            findings.append(
                _make_finding(
                    "PGRLS-020",
                    f"function:{fn.get('name', 'unknown')}",
                    f"RLS helper function '{fn.get('name', 'unknown')}' is not marked LEAKPROOF, risking error-oracle data leakage or index-pushdown prevention.",
                )
            )

    return findings


def audit_postgres_ddl(sql_text: str) -> list[Finding]:
    """Parse raw PostgreSQL DDL SQL and audit it against PGRLS-001..020."""
    snapshot = parse_sql_ddl_to_snapshot(sql_text)
    return audit_postgres_snapshot(snapshot)


def audit_postgres_input(source: dict[str, Any] | str) -> list[Finding]:
    """Audit either a structured JSON dict, a JSON string, or raw SQL DDL text."""
    if isinstance(source, dict):
        return audit_postgres_snapshot(source)
    stripped = source.strip()
    if stripped.startswith("{"):
        return audit_postgres_snapshot(json.loads(stripped))
    return audit_postgres_ddl(source)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"{TOOL_NAME} ({TOOL_SKU}/{TOOL_ID}) - PostgreSQL RLS & PII Vault Auditor"
    )
    parser.add_argument("--input", required=True, help="Path to JSON snapshot or .sql DDL file")
    parser.add_argument("--json-out", help="Optional path to write JSON findings")
    args = parser.parse_args(argv)

    raw = Path(args.input).read_text(encoding="utf-8")
    findings = audit_postgres_input(raw)
    payload = {
        "tool": TOOL_NAME,
        "sku": TOOL_SKU,
        "tool_id": TOOL_ID,
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    output = json.dumps(payload, indent=2)
    if args.json_out:
        Path(args.json_out).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)
    return 2 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
