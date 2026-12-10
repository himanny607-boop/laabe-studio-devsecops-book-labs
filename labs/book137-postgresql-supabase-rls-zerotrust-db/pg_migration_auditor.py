#!/usr/bin/env python3
"""
pg_migration_auditor.py — Zero-Dependency PostgreSQL Migration Lock & SQLi Static Analyzer.

Implements 20 deterministic migration lock safety, privilege hygiene, credential leak,
and PL/pgSQL injection rules (PGMIG-001 through PGMIG-020).

Pure Python 3.11+ standard library only. No third-party packages required.
Companion to:
  PostgreSQL, Supabase RLS & Zero-Trust Database Security Playbook
  Laabe Studio Zero-Dependency Engineering Manuals (Volume 16)
"""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

from pg_rls_auditor import (
    Finding,
    RuleSpec,
    SEVERITY_ORDER,
    _snippet_at,
    normalize_ident,
    split_schema_table,
    split_sql_statements,
)


MIGRATION_RULES: Dict[str, RuleSpec] = {
    "PGMIG-001": RuleSpec(
        rule_id="PGMIG-001",
        title="Missing SET lock_timeout before DDL migration",
        severity="HIGH",
        cwe="CWE-667",
        description=(
            "Executing DDL (ALTER TABLE, CREATE INDEX, DROP) without a bounded "
            "lock_timeout allows a blocked ACCESS EXCLUSIVE lock request to queue "
            "behind a long-running query and stall all subsequent application reads "
            "and writes."
        ),
        remediation=(
            "Place 'SET lock_timeout = ''2s'';' (or 'SET LOCAL lock_timeout = ''2s'';') "
            "before the first DDL statement and retry with backoff if lock acquisition fails."
        ),
    ),
    "PGMIG-002": RuleSpec(
        rule_id="PGMIG-002",
        title="Missing SET statement_timeout in migration script",
        severity="MEDIUM",
        cwe="CWE-400",
        description=(
            "A migration script containing DDL or bulk DML does not set a bounded "
            "statement_timeout, risking runaway table scans or lock holds during "
            "production deploys."
        ),
        remediation=(
            "Add 'SET statement_timeout = ''30s'';' (or an explicit bounded budget) "
            "at the start of the migration script."
        ),
    ),
    "PGMIG-003": RuleSpec(
        rule_id="PGMIG-003",
        title="CREATE INDEX or DROP INDEX without CONCURRENTLY",
        severity="HIGH",
        cwe="CWE-667",
        description=(
            "Standard CREATE INDEX acquires a SHARE lock blocking all INSERT/UPDATE/DELETE "
            "traffic, and DROP INDEX acquires an ACCESS EXCLUSIVE lock blocking all queries."
        ),
        remediation=(
            "Use 'CREATE INDEX CONCURRENTLY' and 'DROP INDEX CONCURRENTLY' outside "
            "an explicit BEGIN/COMMIT transaction block."
        ),
    ),
    "PGMIG-004": RuleSpec(
        rule_id="PGMIG-004",
        title="Table-rewriting ALTER TABLE (volatile DEFAULT or ALTER COLUMN TYPE)",
        severity="HIGH",
        cwe="CWE-667",
        description=(
            "Adding a column with a volatile DEFAULT (e.g., random(), clock_timestamp(), "
            "gen_random_uuid(), uuid_generate_v4(), nextval()) or changing a column's "
            "data type triggers a full table rewrite under an ACCESS EXCLUSIVE lock."
        ),
        remediation=(
            "Use the expand-and-contract pattern: add a nullable column with no volatile "
            "default, backfill in small batches, attach the default for new rows, and "
            "add a NOT VALID constraint followed by VALIDATE CONSTRAINT."
        ),
    ),
    "PGMIG-005": RuleSpec(
        rule_id="PGMIG-005",
        title="ADD CONSTRAINT CHECK or FOREIGN KEY without NOT VALID",
        severity="HIGH",
        cwe="CWE-667",
        description=(
            "Adding a CHECK or FOREIGN KEY constraint without NOT VALID forces "
            "PostgreSQL to scan the entire table while holding an ACCESS EXCLUSIVE "
            "or SHARE ROW EXCLUSIVE lock."
        ),
        remediation=(
            "Add the constraint with 'NOT VALID' first (metadata-only lock), then run "
            "'ALTER TABLE ... VALIDATE CONSTRAINT <name>;' which takes only a "
            "SHARE UPDATE EXCLUSIVE lock."
        ),
    ),
    "PGMIG-006": RuleSpec(
        rule_id="PGMIG-006",
        title="Unapproved destructive DROP TABLE / DROP SCHEMA / TRUNCATE CASCADE",
        severity="CRITICAL",
        cwe="CWE-749",
        description=(
            "A migration executes a destructive DROP TABLE, DROP SCHEMA, or "
            "TRUNCATE ... CASCADE without an explicit review approval marker."
        ),
        remediation=(
            "Verify zero live readers, take a point-in-time backup/snapshot, and "
            "document explicit approval with '-- pg-mig: approved-destructive'."
        ),
    ),
    "PGMIG-007": RuleSpec(
        rule_id="PGMIG-007",
        title="ALTER TABLE DROP COLUMN without deprecation/backfill guard",
        severity="MEDIUM",
        cwe="CWE-664",
        description=(
            "Dropping a column in the same release as application code changes "
            "breaks rolling deploys and in-flight ORM queries referencing that column."
        ),
        remediation=(
            "Deploy code that stops reading/writing the column first, verify zero "
            "references in production telemetry, and mark the cleanup migration "
            "with '-- pg-mig: column-deprecated'."
        ),
    ),
    "PGMIG-008": RuleSpec(
        rule_id="PGMIG-008",
        title="GRANT ALL or CREATE ON SCHEMA public TO PUBLIC (CVE-2018-1058)",
        severity="CRITICAL",
        cwe="CWE-426",
        description=(
            "Granting CREATE or ALL on schema public to PUBLIC allows any database "
            "user to create shadowing objects in public and hijack superuser or "
            "application queries via search_path (CVE-2018-1058)."
        ),
        remediation=(
            "Execute 'REVOKE CREATE ON SCHEMA public FROM PUBLIC;' and grant schema "
            "object creation strictly to dedicated migration owner roles."
        ),
    ),
    "PGMIG-009": RuleSpec(
        rule_id="PGMIG-009",
        title="Dynamic PL/pgSQL EXECUTE with string concatenation (SQL Injection)",
        severity="CRITICAL",
        cwe="CWE-89",
        description=(
            "Constructing dynamic SQL inside PL/pgSQL EXECUTE using string "
            "concatenation ('||') enables SQL injection whenever untrusted input "
            "reaches identifiers or literal values."
        ),
        remediation=(
            "Use 'EXECUTE format(''... %I ... %L ...'', ident_var, val_var)' or "
            "bind values safely with 'EXECUTE ''... $1 ...'' USING val_var'."
        ),
    ),
    "PGMIG-010": RuleSpec(
        rule_id="PGMIG-010",
        title="Weak password or secret hashing (MD5/SHA1/unsalted digest) in SQL",
        severity="HIGH",
        cwe="CWE-328",
        description=(
            "Using md5(), sha1, or unsalted pgcrypto digest() for passwords or "
            "credentials permits rapid offline cracking if table snapshots leak."
        ),
        remediation=(
            "Use pgcrypto crypt(password, gen_salt('bf', 12)) or application-layer "
            "Argon2id/scrypt hashing with per-credential random salts."
        ),
    ),
    "PGMIG-011": RuleSpec(
        rule_id="PGMIG-011",
        title="Hardcoded PostgreSQL DSN, role password, or Supabase service_role JWT",
        severity="CRITICAL",
        cwe="CWE-798",
        description=(
            "A SQL migration embeds a plaintext PostgreSQL connection URI with "
            "credentials, a hardcoded CREATE/ALTER ROLE PASSWORD literal, or a "
            "Supabase service_role JWT secret."
        ),
        remediation=(
            "Remove all embedded secrets from version-controlled SQL, rotate "
            "exposed credentials immediately, and inject secrets via Vault/KMS "
            "or runtime environment parameters."
        ),
    ),
    "PGMIG-012": RuleSpec(
        rule_id="PGMIG-012",
        title="DISABLE TRIGGER ALL or session_replication_role = 'replica' bypass",
        severity="CRITICAL",
        cwe="CWE-863",
        description=(
            "Disabling all triggers or switching session_replication_role to "
            "'replica' silently bypasses foreign key referential integrity, "
            "audit logging triggers, and custom authorization hooks."
        ),
        remediation=(
            "Remove DISABLE TRIGGER ALL and session_replication_role = 'replica' "
            "from standard migrations; perform bulk loads through controlled "
            "maintenance windows with explicit post-load constraint validation."
        ),
    ),
    "PGMIG-013": RuleSpec(
        rule_id="PGMIG-013",
        title="Unbalanced SET ROLE or permissive ALTER DEFAULT PRIVILEGES to PUBLIC",
        severity="HIGH",
        cwe="CWE-269",
        description=(
            "Calling SET ROLE without a matching RESET ROLE leaks elevated "
            "privileges across pooled sessions; ALTER DEFAULT PRIVILEGES granting "
            "rights to PUBLIC/anon automatically exposes all future objects."
        ),
        remediation=(
            "Pair every SET ROLE with RESET ROLE (or use SET LOCAL ROLE inside a "
            "transaction), and restrict ALTER DEFAULT PRIVILEGES to named app roles."
        ),
    ),
    "PGMIG-014": RuleSpec(
        rule_id="PGMIG-014",
        title="Unbounded UPDATE or DELETE without WHERE clause in migration",
        severity="CRITICAL",
        cwe="CWE-749",
        description=(
            "An UPDATE or DELETE statement without a WHERE clause rewrites or "
            "deletes every row in the table in a single transaction, causing "
            "severe WAL bloat, lock contention, or catastrophic data loss."
        ),
        remediation=(
            "Always scope data migrations with an explicit WHERE predicate and "
            "execute large backfills in bounded key-range batches."
        ),
    ),
    "PGMIG-015": RuleSpec(
        rule_id="PGMIG-015",
        title="VACUUM FULL inside online migration acquires exclusive lock",
        severity="HIGH",
        cwe="CWE-667",
        description=(
            "VACUUM FULL rewrites the entire table heap and holds an ACCESS "
            "EXCLUSIVE lock for the entire duration, causing full service outage "
            "on busy tables."
        ),
        remediation=(
            "Use regular VACUUM (ANALYZE), tune autovacuum scale factors, or "
            "reclaim bloat online with pg_repack instead of VACUUM FULL."
        ),
    ),
    "PGMIG-016": RuleSpec(
        rule_id="PGMIG-016",
        title="UNLOGGED table used for financial, audit, or authentication data",
        severity="HIGH",
        cwe="CWE-754",
        description=(
            "PostgreSQL UNLOGGED tables bypass the write-ahead log (WAL) and are "
            "automatically truncated after any crash, unclean shutdown, or standby "
            "promotion."
        ),
        remediation=(
            "Remove UNLOGGED from durable business tables (billing, ledger, "
            "audit, auth, payments, orders); reserve UNLOGGED strictly for "
            "ephemeral rebuildable caches."
        ),
    ),
    "PGMIG-017": RuleSpec(
        rule_id="PGMIG-017",
        title="Untrusted procedural language or COPY ... PROGRAM OS command execution",
        severity="CRITICAL",
        cwe="CWE-78",
        description=(
            "Creating untrusted languages (plpythonu, plperlu, plsh, pltclu, c) "
            "or executing COPY ... FROM/TO PROGRAM grants arbitrary operating "
            "system command execution as the postgres daemon user."
        ),
        remediation=(
            "Disallow untrusted procedural languages and COPY PROGRAM in migrations; "
            "use trusted languages (plpgsql, sql) and out-of-band ETL pipelines."
        ),
    ),
    "PGMIG-018": RuleSpec(
        rule_id="PGMIG-018",
        title="Foreign Data Wrapper (CREATE SERVER/USER MAPPING) with plaintext password",
        severity="HIGH",
        cwe="CWE-256",
        description=(
            "Embedding a plaintext password option in CREATE SERVER or CREATE USER "
            "MAPPING stores credentials in migration history and pg_user_mappings."
        ),
        remediation=(
            "Authenticate FDW connections using mTLS client certificates, IAM/GSSAPI, "
            "or secrets injected from Vault outside committed migration SQL."
        ),
    ),
    "PGMIG-019": RuleSpec(
        rule_id="PGMIG-019",
        title="ALTER SYSTEM/DATABASE disabling fsync, synchronous_commit, or row_security",
        severity="CRITICAL",
        cwe="CWE-755",
        description=(
            "Disabling fsync, full_page_writes, synchronous_commit, or row_security "
            "at the system or database level risks silent data corruption on crash "
            "or global bypass of Row-Level Security."
        ),
        remediation=(
            "Keep fsync = on, full_page_writes = on, synchronous_commit = on, and "
            "row_security = on in all production clusters."
        ),
    ),
    "PGMIG-020": RuleSpec(
        rule_id="PGMIG-020",
        title="CONCURRENTLY inside transaction block or missing migration transaction boundary",
        severity="HIGH",
        cwe="CWE-662",
        description=(
            "Running CREATE/DROP INDEX CONCURRENTLY or REINDEX CONCURRENTLY inside "
            "an explicit BEGIN...COMMIT block always fails at runtime in PostgreSQL. "
            "Conversely, multi-statement non-concurrent DDL without BEGIN...COMMIT "
            "leaves schemas half-migrated on partial failure."
        ),
        remediation=(
            "Isolate CONCURRENTLY operations in standalone non-transactional migration "
            "files, and wrap multi-statement standard DDL migrations in explicit "
            "BEGIN ... COMMIT blocks."
        ),
    ),
}


DURABLE_TABLE_KEYWORDS: Tuple[str, ...] = (
    "audit",
    "auth",
    "billing",
    "credential",
    "financial",
    "invoice",
    "ledger",
    "order",
    "payment",
    "payout",
    "secret",
    "session",
    "token",
    "transaction",
    "user",
    "wallet",
)

VOLATILE_DEFAULT_PATTERNS = re.compile(
    r"\b(?:random|clock_timestamp|timeofday|gen_random_uuid|uuid_generate_v4|"
    r"uuid_generate_v1|nextval|txid_current)\s*\(",
    re.IGNORECASE,
)

DDL_START_PATTERN = re.compile(
    r"^(?:ALTER\s+TABLE|CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+(?:TABLE|INDEX|SCHEMA|VIEW|COLUMN)|"
    r"CREATE\s+(?:UNLOGGED\s+)?TABLE|TRUNCATE\b|VACUUM\b|REINDEX\b)",
    re.IGNORECASE,
)

UNTRUSTED_LANGS = {"plpythonu", "plpython3u", "plpython2u", "plperlu", "plsh", "pltclu", "c"}


def _is_supabase_service_role_jwt(token: str) -> bool:
    """Decode a JWT payload (stdlib base64) to verify if it asserts service_role."""
    parts = token.split(".")
    if len(parts) != 3:
        return False
    payload_b64 = parts[1]
    pad = "=" * ((4 - len(payload_b64) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload_b64 + pad).decode("utf-8", errors="ignore")
        obj = json.loads(decoded)
        return isinstance(obj, dict) and str(obj.get("role", "")).lower() == "service_role"
    except Exception:
        return False


class PgMigrationAuditor:
    """
    Deterministic PostgreSQL migration safety, lock discipline, and SQL injection auditor.
    """

    def __init__(self) -> None:
        self.rules = MIGRATION_RULES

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
                category="migration",
            )
        )

    def audit_files(self, paths: Sequence[Path]) -> List[Finding]:
        all_findings: List[Finding] = []
        for p in sorted(paths):
            sql = p.read_text(encoding="utf-8", errors="replace")
            all_findings.extend(self.audit_sql(sql, str(p)))
        all_findings.sort(
            key=lambda f: (
                -SEVERITY_ORDER.get(f.severity, 0),
                f.file_path,
                f.line,
                f.rule_id,
            )
        )
        return all_findings

    def audit_sql(self, sql: str, file_path: str = "<migration>.sql") -> List[Finding]:
        findings: List[Finding] = []
        lines = sql.splitlines()
        stmts = split_sql_statements(sql)
        if not stmts:
            return findings

        has_lock_timeout = False
        has_stmt_timeout = False
        first_ddl_stmt = None
        first_work_stmt = None

        in_tx = False
        has_explicit_tx = False
        non_concurrent_ddl_count = 0
        has_concurrent_ddl = False
        set_role_depth = 0
        last_set_role_stmt = None

        for stmt in stmts:
            c = stmt.cleaned
            snip = _snippet_at(lines, stmt.start_line)

            # Track transaction boundaries
            if re.match(r"^(?:BEGIN|START\s+TRANSACTION)\b", c, re.IGNORECASE):
                in_tx = True
                has_explicit_tx = True
                continue
            if re.match(r"^(?:COMMIT|END|ROLLBACK)\b", c, re.IGNORECASE):
                in_tx = False
                continue

            # Track lock_timeout / statement_timeout
            if re.match(r"^SET\s+(?:LOCAL\s+)?lock_timeout\s*(?:=|TO)\s*", c, re.IGNORECASE):
                if not re.search(r"(?:=|TO)\s*['\"]?0(?:ms|s)?['\"]?\b", c, re.IGNORECASE):
                    has_lock_timeout = True
                continue
            if re.match(r"^SET\s+(?:LOCAL\s+)?statement_timeout\s*(?:=|TO)\s*", c, re.IGNORECASE):
                if not re.search(r"(?:=|TO)\s*['\"]?0(?:ms|s)?['\"]?\b", c, re.IGNORECASE):
                    has_stmt_timeout = True
                continue

            # Detect DDL / bulk DML for timeout & transaction checks
            is_ddl = bool(DDL_START_PATTERN.match(c))
            is_concurrent = bool(
                re.match(
                    r"^(?:CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX|REINDEX)\s+CONCURRENTLY\b",
                    c,
                    re.IGNORECASE,
                )
            )
            if is_ddl:
                if first_ddl_stmt is None:
                    first_ddl_stmt = (stmt, snip)
                if first_work_stmt is None:
                    first_work_stmt = (stmt, snip)
                if is_concurrent:
                    has_concurrent_ddl = True
                    # PGMIG-020 Case A: CONCURRENTLY inside explicit BEGIN...COMMIT
                    if in_tx:
                        self._emit(
                            findings,
                            "PGMIG-020",
                            file_path,
                            stmt.start_line,
                            stmt.start_col,
                            (
                                "CONCURRENTLY DDL statement cannot run inside an explicit "
                                "BEGIN ... COMMIT transaction block."
                            ),
                            snip,
                        )
                else:
                    non_concurrent_ddl_count += 1
            elif re.match(r"^(?:UPDATE|DELETE|INSERT)\b", c, re.IGNORECASE):
                if first_work_stmt is None:
                    first_work_stmt = (stmt, snip)

            # PGMIG-003: CREATE/DROP INDEX without CONCURRENTLY
            if re.match(r"^CREATE\s+(?:UNIQUE\s+)?INDEX\b", c, re.IGNORECASE):
                if not re.match(r"^CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\b", c, re.IGNORECASE):
                    self._emit(
                        findings,
                        "PGMIG-003",
                        file_path,
                        stmt.start_line,
                        stmt.start_col,
                        "CREATE INDEX without CONCURRENTLY acquires a write-blocking SHARE lock.",
                        snip,
                    )
            elif re.match(r"^DROP\s+INDEX\b", c, re.IGNORECASE):
                if not re.match(r"^DROP\s+INDEX\s+CONCURRENTLY\b", c, re.IGNORECASE):
                    self._emit(
                        findings,
                        "PGMIG-003",
                        file_path,
                        stmt.start_line,
                        stmt.start_col,
                        "DROP INDEX without CONCURRENTLY acquires an ACCESS EXCLUSIVE lock.",
                        snip,
                    )

            # ALTER TABLE checks: PGMIG-004, PGMIG-005, PGMIG-007, PGMIG-012
            if re.match(r"^ALTER\s+TABLE\b", c, re.IGNORECASE):
                # PGMIG-004: ADD COLUMN ... DEFAULT <volatile> or ALTER COLUMN ... TYPE
                m_add_def = re.search(
                    r"\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[\"A-Za-z0-9_]+\s+[^,;]*\bDEFAULT\s+([^,;]+)",
                    c,
                    re.IGNORECASE,
                )
                if m_add_def and VOLATILE_DEFAULT_PATTERNS.search(m_add_def.group(1)):
                    self._emit(
                        findings,
                        "PGMIG-004",
                        file_path,
                        stmt.start_line,
                        stmt.start_col,
                        (
                            f"ALTER TABLE ADD COLUMN with volatile DEFAULT ({m_add_def.group(1).strip()}) "
                            "triggers a full table rewrite under ACCESS EXCLUSIVE lock."
                        ),
                        snip,
                    )
                if re.search(
                    r"\bALTER\s+(?:COLUMN\s+)?[\"A-Za-z0-9_]+\s+(?:SET\s+DATA\s+)?TYPE\b",
                    c,
                    re.IGNORECASE,
                ):
                    self._emit(
                        findings,
                        "PGMIG-004",
                        file_path,
                        stmt.start_line,
                        stmt.start_col,
                        "ALTER TABLE ALTER COLUMN TYPE can trigger a blocking full table rewrite.",
                        snip,
                    )

                # PGMIG-005: ADD CONSTRAINT ... CHECK / FOREIGN KEY without NOT VALID
                if re.search(
                    r"\bADD\s+(?:CONSTRAINT\s+[\"A-Za-z0-9_]+\s+)?(?:CHECK\s*\(|FOREIGN\s+KEY\s*\()",
                    c,
                    re.IGNORECASE,
                ):
                    if not re.search(r"\bNOT\s+VALID\b", c, re.IGNORECASE):
                        self._emit(
                            findings,
                            "PGMIG-005",
                            file_path,
                            stmt.start_line,
                            stmt.start_col,
                            (
                                "ALTER TABLE ADD CONSTRAINT (CHECK/FOREIGN KEY) without NOT VALID "
                                "acquires a blocking full-table validation lock."
                            ),
                            snip,
                        )

                # PGMIG-007: DROP COLUMN without deprecation guard
                if re.search(r"\bDROP\s+COLUMN\b", c, re.IGNORECASE):
                    if "column-deprecated" not in stmt.leading_comments.lower():
                        self._emit(
                            findings,
                            "PGMIG-007",
                            file_path,
                            stmt.start_line,
                            stmt.start_col,
                            (
                                "ALTER TABLE DROP COLUMN lacks '-- pg-mig: column-deprecated' "
                                "guard verifying zero active readers."
                            ),
                            snip,
                        )

                # PGMIG-012: DISABLE TRIGGER ALL
                if re.search(r"\bDISABLE\s+TRIGGER\s+ALL\b", c, re.IGNORECASE):
                    self._emit(
                        findings,
                        "PGMIG-012",
                        file_path,
                        stmt.start_line,
                        stmt.start_col,
                        "ALTER TABLE DISABLE TRIGGER ALL bypasses referential integrity and audit triggers.",
                        snip,
                    )

            # PGMIG-006: Destructive DROP TABLE / DROP SCHEMA / TRUNCATE ... CASCADE
            if re.match(
                r"^(?:DROP\s+(?:TABLE|SCHEMA)\b|TRUNCATE\s+.*\bCASCADE\b)",
                c,
                re.IGNORECASE | re.DOTALL,
            ):
                if "approved-destructive" not in stmt.leading_comments.lower():
                    self._emit(
                        findings,
                        "PGMIG-006",
                        file_path,
                        stmt.start_line,
                        stmt.start_col,
                        (
                            "Destructive DROP TABLE/SCHEMA or TRUNCATE CASCADE lacks "
                            "'-- pg-mig: approved-destructive' marker."
                        ),
                        snip,
                    )

            # PGMIG-008: GRANT ALL / CREATE ON SCHEMA public TO PUBLIC (CVE-2018-1058)
            if re.match(
                r"^GRANT\s+(?:ALL(?:\s+PRIVILEGES)?|CREATE)\s+ON\s+SCHEMA\s+[\"]?public[\"]?\s+TO\s+.*\bPUBLIC\b",
                c,
                re.IGNORECASE,
            ):
                self._emit(
                    findings,
                    "PGMIG-008",
                    file_path,
                    stmt.start_line,
                    stmt.start_col,
                    "Granting CREATE/ALL on schema public to PUBLIC enables CVE-2018-1058 search_path hijacking.",
                    snip,
                )

            # PGMIG-009: Dynamic EXECUTE with string concatenation '||' (PL/pgSQL SQLi)
            for m_exec in re.finditer(r"\bEXECUTE\s+([^;]+);", c, re.IGNORECASE | re.DOTALL):
                exec_body = m_exec.group(1)
                if "||" in exec_body and not re.search(r"\bformat\s*\(", exec_body, re.IGNORECASE):
                    self._emit(
                        findings,
                        "PGMIG-009",
                        file_path,
                        stmt.start_line,
                        stmt.start_col,
                        (
                            "Dynamic PL/pgSQL EXECUTE builds SQL via string concatenation ('||') "
                            "instead of format(%I/%L) or USING parameter binding."
                        ),
                        snip,
                    )
                    break

            # PGMIG-010: Weak password/secret hashing (md5 / sha1 / unsalted digest)
            if re.search(r"\b(?:md5\s*\(|digest\s*\([^)]*,\s*'(?:md5|sha1|sha256)'\s*\))", c, re.IGNORECASE):
                # Avoid false positive on non-credential checksum comment marker
                if not re.search(r"\bcrypt\s*\(|\bhmac\s*\(", c, re.IGNORECASE):
                    if re.search(
                        r"password|passwd|secret|token|pin|hash|credential|auth|user",
                        c,
                        re.IGNORECASE,
                    ):
                        self._emit(
                            findings,
                            "PGMIG-010",
                            file_path,
                            stmt.start_line,
                            stmt.start_col,
                            "Weak/unsalted hash function (md5/digest) used on credential or secret material.",
                            snip,
                        )

            # PGMIG-011: Hardcoded PostgreSQL DSN, role password, or Supabase service_role JWT
            secret_reason = None
            if re.search(r"postgres(?:ql)?://[^/\s:'\"]+:[^@\s'\"]+@[^\s'\"]+", c, re.IGNORECASE):
                secret_reason = "Hardcoded PostgreSQL DSN with embedded credentials"
            elif re.search(
                r"\b(?:CREATE|ALTER)\s+(?:ROLE|USER)\s+[\"A-Za-z0-9_]+.*?\b(?:ENCRYPTED\s+|UNENCRYPTED\s+)?PASSWORD\s+'[^']{4,}'",
                c,
                re.IGNORECASE | re.DOTALL,
            ):
                secret_reason = "Hardcoded literal password in CREATE/ALTER ROLE statement"
            else:
                for m_jwt in re.finditer(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", c):
                    if _is_supabase_service_role_jwt(m_jwt.group(0)):
                        secret_reason = "Embedded Supabase service_role JWT secret"
                        break
                if not secret_reason and re.search(r"\bsb_secret_[A-Za-z0-9_-]{16,}\b", c):
                    secret_reason = "Embedded Supabase sb_secret_ key"

            if secret_reason:
                self._emit(
                    findings,
                    "PGMIG-011",
                    file_path,
                    stmt.start_line,
                    stmt.start_col,
                    f"{secret_reason} detected in SQL migration.",
                    snip,
                )

            # PGMIG-012: session_replication_role = 'replica'
            if re.match(
                r"^SET\s+(?:LOCAL\s+|SESSION\s+)?session_replication_role\s*(?:=|TO)\s*'?replica'?",
                c,
                re.IGNORECASE,
            ):
                self._emit(
                    findings,
                    "PGMIG-012",
                    file_path,
                    stmt.start_line,
                    stmt.start_col,
                    "Setting session_replication_role = 'replica' disables FK and audit triggers.",
                    snip,
                )

            # PGMIG-013: SET ROLE / RESET ROLE imbalance or ALTER DEFAULT PRIVILEGES to PUBLIC/anon
            if re.match(r"^SET\s+(?!LOCAL\b)ROLE\b", c, re.IGNORECASE):
                if not re.match(r"^SET\s+ROLE\s+NONE\b", c, re.IGNORECASE):
                    set_role_depth += 1
                    last_set_role_stmt = (stmt, snip)
                else:
                    set_role_depth = max(0, set_role_depth - 1)
            elif re.match(r"^RESET\s+ROLE\b", c, re.IGNORECASE):
                set_role_depth = max(0, set_role_depth - 1)
            elif re.match(
                r"^ALTER\s+DEFAULT\s+PRIVILEGES\b.*\bGRANT\b.*\bTO\s+.*\b(?:PUBLIC|anon)\b",
                c,
                re.IGNORECASE | re.DOTALL,
            ):
                self._emit(
                    findings,
                    "PGMIG-013",
                    file_path,
                    stmt.start_line,
                    stmt.start_col,
                    "ALTER DEFAULT PRIVILEGES automatically grants rights on future objects to PUBLIC/anon.",
                    snip,
                )

            # PGMIG-014: Unbounded UPDATE or DELETE without WHERE clause
            if re.match(r"^(?:UPDATE|DELETE\s+FROM)\b", c, re.IGNORECASE):
                if not re.search(r"\bWHERE\b", c, re.IGNORECASE):
                    op = "UPDATE" if c.upper().startswith("UPDATE") else "DELETE"
                    self._emit(
                        findings,
                        "PGMIG-014",
                        file_path,
                        stmt.start_line,
                        stmt.start_col,
                        f"Unbounded {op} statement without a WHERE clause mutates the entire table.",
                        snip,
                    )

            # PGMIG-015: VACUUM FULL
            if re.match(r"^VACUUM\s+(?:\([^)]*\bFULL\b[^)]*\)|FULL\b)", c, re.IGNORECASE):
                self._emit(
                    findings,
                    "PGMIG-015",
                    file_path,
                    stmt.start_line,
                    stmt.start_col,
                    "VACUUM FULL acquires an ACCESS EXCLUSIVE lock and rewrites the table offline.",
                    snip,
                )

            # PGMIG-016: UNLOGGED table for financial/audit/auth data
            m_unlog = re.match(
                r"^CREATE\s+UNLOGGED\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([\"A-Za-z0-9_.]+)",
                c,
                re.IGNORECASE,
            )
            if m_unlog:
                _, tbl = split_schema_table(m_unlog.group(1))
                if any(kw in tbl.lower() for kw in DURABLE_TABLE_KEYWORDS):
                    self._emit(
                        findings,
                        "PGMIG-016",
                        file_path,
                        stmt.start_line,
                        stmt.start_col,
                        (
                            f"Durable domain table '{tbl}' is declared UNLOGGED and will "
                            "be truncated on crash or failover."
                        ),
                        snip,
                    )

            # PGMIG-017: Untrusted procedural language or COPY ... PROGRAM
            m_lang = re.match(
                r"^CREATE\s+(?:OR\s+REPLACE\s+)?(?:TRUSTED\s+)?(?:PROCEDURAL\s+)?LANGUAGE\s+([\"A-Za-z0-9_]+)",
                c,
                re.IGNORECASE,
            )
            if m_lang and normalize_ident(m_lang.group(1)) in UNTRUSTED_LANGS:
                self._emit(
                    findings,
                    "PGMIG-017",
                    file_path,
                    stmt.start_line,
                    stmt.start_col,
                    f"Creating untrusted procedural language '{m_lang.group(1)}' permits OS command execution.",
                    snip,
                )
            elif re.match(
                r"^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\b.*\bLANGUAGE\s+([\"A-Za-z0-9_]+)\b",
                c,
                re.IGNORECASE | re.DOTALL,
            ):
                m_flang = re.search(r"\bLANGUAGE\s+([\"A-Za-z0-9_]+)\b", c, re.IGNORECASE)
                if m_flang and normalize_ident(m_flang.group(1)) in UNTRUSTED_LANGS:
                    self._emit(
                        findings,
                        "PGMIG-017",
                        file_path,
                        stmt.start_line,
                        stmt.start_col,
                        f"Function uses untrusted language '{m_flang.group(1)}' with host OS access.",
                        snip,
                    )
            elif re.match(r"^COPY\b.*\b(?:FROM|TO)\s+PROGRAM\b", c, re.IGNORECASE | re.DOTALL):
                self._emit(
                    findings,
                    "PGMIG-017",
                    file_path,
                    stmt.start_line,
                    stmt.start_col,
                    "COPY ... FROM/TO PROGRAM executes arbitrary operating system commands on the DB host.",
                    snip,
                )

            # PGMIG-018: FDW CREATE SERVER / USER MAPPING with plaintext password
            if re.match(
                r"^CREATE\s+(?:USER\s+MAPPING|SERVER)\b.*\bOPTIONS\s*\([^)]*\bpassword\s+'[^']+'",
                c,
                re.IGNORECASE | re.DOTALL,
            ):
                self._emit(
                    findings,
                    "PGMIG-018",
                    file_path,
                    stmt.start_line,
                    stmt.start_col,
                    "Foreign Data Wrapper mapping embeds a plaintext password inside migration SQL.",
                    snip,
                )

            # PGMIG-019: ALTER SYSTEM / ALTER DATABASE disabling durability or row_security
            m_sys = re.match(
                r"^ALTER\s+(?:SYSTEM|DATABASE\s+[\"A-Za-z0-9_]+)\s+SET\s+"
                r"(fsync|synchronous_commit|full_page_writes|row_security)\s*(?:=|TO)\s*([^\s;]+)",
                c,
                re.IGNORECASE,
            )
            if m_sys:
                param = m_sys.group(1).lower()
                val = m_sys.group(2).strip("'\"").lower()
                if val in {"off", "false", "0", "no"}:
                    self._emit(
                        findings,
                        "PGMIG-019",
                        file_path,
                        stmt.start_line,
                        stmt.start_col,
                        f"Dangerous cluster/database setting disables '{param}' ({val}).",
                        snip,
                    )

        # --- File-level post-checks ---
        # PGMIG-001: Missing SET lock_timeout before DDL
        if first_ddl_stmt is not None and not has_lock_timeout:
            s_obj, s_snip = first_ddl_stmt
            self._emit(
                findings,
                "PGMIG-001",
                file_path,
                s_obj.start_line,
                s_obj.start_col,
                "DDL migration executes without a bounded SET lock_timeout guard.",
                s_snip,
            )

        # PGMIG-002: Missing SET statement_timeout in migration script
        if first_work_stmt is not None and not has_stmt_timeout:
            s_obj, s_snip = first_work_stmt
            self._emit(
                findings,
                "PGMIG-002",
                file_path,
                s_obj.start_line,
                s_obj.start_col,
                "Migration script executes DDL/DML without a bounded SET statement_timeout.",
                s_snip,
            )

        # PGMIG-013: Unbalanced SET ROLE without RESET ROLE
        if set_role_depth > 0 and last_set_role_stmt is not None:
            s_obj, s_snip = last_set_role_stmt
            self._emit(
                findings,
                "PGMIG-013",
                file_path,
                s_obj.start_line,
                s_obj.start_col,
                "SET ROLE is not balanced by a matching RESET ROLE or SET ROLE NONE.",
                s_snip,
            )

        # PGMIG-020 Case B: Multi-DDL migration missing explicit transaction boundary
        if non_concurrent_ddl_count >= 2 and not has_explicit_tx and not has_concurrent_ddl:
            s_obj, s_snip = first_ddl_stmt
            self._emit(
                findings,
                "PGMIG-020",
                file_path,
                s_obj.start_line,
                s_obj.start_col,
                (
                    f"Migration runs {non_concurrent_ddl_count} DDL statements without an "
                    "explicit BEGIN ... COMMIT transaction boundary."
                ),
                s_snip,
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
