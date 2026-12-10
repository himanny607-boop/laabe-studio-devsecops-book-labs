#!/usr/bin/env python3
"""
pg_hba_config_auditor.py — Zero-Dependency PostgreSQL & Supabase Configuration Auditor.

Implements 15 deterministic hardening rules (PGCFG-001 through PGCFG-015) across:
  - pg_hba.conf (authentication methods, TLS enforcement, superuser remote exposure)
  - postgresql.conf (SSL/TLS protocol, ciphers, password_encryption, row_security,
    timeouts, listen_addresses, audit logging & actor traceability)
  - .env / environment files (client-exposed Supabase service_role keys, sslmode)
  - Supabase config.toml (verify_jwt, PostgREST exposed schemas, anonymous sign-ins)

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
from typing import Dict, List, Optional, Sequence, Tuple

from pg_rls_auditor import Finding, RuleSpec, SEVERITY_ORDER


CONFIG_RULES: Dict[str, RuleSpec] = {
    "PGCFG-001": RuleSpec(
        rule_id="PGCFG-001",
        title="pg_hba.conf permits unauthenticated 'trust' login",
        severity="CRITICAL",
        cwe="CWE-287",
        description=(
            "The 'trust' authentication method allows any client matching the "
            "connection rule to connect as the requested PostgreSQL role with "
            "zero password or certificate verification."
        ),
        remediation=(
            "Replace 'trust' with 'scram-sha-256' (or 'peer' for local Unix "
            "domain sockets and 'cert' for mTLS connections)."
        ),
    ),
    "PGCFG-002": RuleSpec(
        rule_id="PGCFG-002",
        title="pg_hba.conf uses cleartext 'password' or legacy 'md5' auth",
        severity="HIGH",
        cwe="CWE-327",
        description=(
            "Cleartext 'password' transmits raw secrets and 'md5' relies on weak "
            "MD5 challenge hashes vulnerable to replay and offline cracking."
        ),
        remediation=(
            "Upgrade all password authentication rules in pg_hba.conf to "
            "'scram-sha-256' and re-hash role passwords."
        ),
    ),
    "PGCFG-003": RuleSpec(
        rule_id="PGCFG-003",
        title="pg_hba.conf allows non-TLS TCP connections (host / hostnossl)",
        severity="CRITICAL",
        cwe="CWE-319",
        description=(
            "A TCP rule uses 'host' or 'hostnossl' on a non-loopback network "
            "(such as 0.0.0.0/0 or ::/0), permitting plaintext authentication "
            "and query traffic over the network."
        ),
        remediation=(
            "Change TCP rules to 'hostssl' (and add explicit 'hostnossl all all "
            "0.0.0.0/0 reject') so unencrypted connections are rejected."
        ),
    ),
    "PGCFG-004": RuleSpec(
        rule_id="PGCFG-004",
        title="pg_hba.conf permits remote superuser ('postgres' / 'all') login over wide CIDR",
        severity="CRITICAL",
        cwe="CWE-250",
        description=(
            "Allowing the postgres superuser (or wildcard 'all' user) to connect "
            "from broad network ranges (0.0.0.0/0, ::/0, or wide subnets) exposes "
            "cluster-wide administrative control to network attackers."
        ),
        remediation=(
            "Restrict 'postgres' to local Unix socket 'peer' auth or a dedicated "
            "bastion /32 CIDR with mTLS ('cert'), and list named application roles "
            "explicitly in pg_hba.conf."
        ),
    ),
    "PGCFG-005": RuleSpec(
        rule_id="PGCFG-005",
        title="postgresql.conf disables TLS (ssl = off)",
        severity="CRITICAL",
        cwe="CWE-319",
        description=(
            "Setting ssl = off disables transport encryption for every client "
            "connection to the PostgreSQL server."
        ),
        remediation=(
            "Enable 'ssl = on' in postgresql.conf and provision valid server "
            "certificate, private key (mode 0600), and CA bundle."
        ),
    ),
    "PGCFG-006": RuleSpec(
        rule_id="PGCFG-006",
        title="postgresql.conf allows TLS protocol older than TLSv1.3",
        severity="HIGH",
        cwe="CWE-326",
        description=(
            "Configuring ssl_min_protocol_version below TLSv1.3 (e.g., TLSv1, "
            "TLSv1.1, or TLSv1.2) weakens transport cryptography and permits "
            "downgrade exposure."
        ),
        remediation=(
            "Set 'ssl_min_protocol_version = ''TLSv1.3''' in postgresql.conf "
            "(or verify TLSv1.2 strictly with AEAD-only ciphers if legacy clients exist)."
        ),
    ),
    "PGCFG-007": RuleSpec(
        rule_id="PGCFG-007",
        title="postgresql.conf binds wildcard listen_addresses = '*'",
        severity="HIGH",
        cwe="CWE-668",
        description=(
            "Binding listen_addresses to '*' exposes the PostgreSQL port across "
            "every network interface, increasing blast radius if firewall rules drift."
        ),
        remediation=(
            "Bind listen_addresses to explicit private VPC interface IPs or "
            "'localhost' behind a zero-trust proxy/PgBouncer tier."
        ),
    ),
    "PGCFG-008": RuleSpec(
        rule_id="PGCFG-008",
        title="postgresql.conf uses legacy password_encryption = md5",
        severity="HIGH",
        cwe="CWE-328",
        description=(
            "password_encryption = md5 stores weak MD5 verifiers in pg_authid "
            "whenever roles are created or passwords are rotated."
        ),
        remediation=(
            "Set 'password_encryption = ''scram-sha-256''' in postgresql.conf "
            "and rotate existing MD5-hashed role credentials."
        ),
    ),
    "PGCFG-009": RuleSpec(
        rule_id="PGCFG-009",
        title="postgresql.conf globally disables Row-Level Security (row_security = off)",
        severity="CRITICAL",
        cwe="CWE-862",
        description=(
            "Setting row_security = off disables PostgreSQL RLS enforcement "
            "globally for roles that can bypass or causes policy errors/bypasses."
        ),
        remediation=(
            "Keep 'row_security = on' in postgresql.conf and enforce FORCE ROW "
            "LEVEL SECURITY on all multi-tenant tables."
        ),
    ),
    "PGCFG-010": RuleSpec(
        rule_id="PGCFG-010",
        title="postgresql.conf allows unbounded query/idle transaction timeouts (= 0)",
        severity="MEDIUM",
        cwe="CWE-400",
        description=(
            "Setting statement_timeout = 0 or idle_in_transaction_session_timeout = 0 "
            "allows runaway queries and abandoned transactions to hold locks and "
            "exhaust connection pools indefinitely."
        ),
        remediation=(
            "Configure bounded defaults such as 'statement_timeout = ''30s''' "
            "and 'idle_in_transaction_session_timeout = ''60s'''."
        ),
    ),
    "PGCFG-011": RuleSpec(
        rule_id="PGCFG-011",
        title="postgresql.conf missing connection or pgaudit security logging",
        severity="MEDIUM",
        cwe="CWE-778",
        description=(
            "Disabling log_connections or log_disconnections, or omitting pgaudit "
            "from shared_preload_libraries, leaves security incidents without "
            "forensic session or DDL/DML audit trails."
        ),
        remediation=(
            "Enable 'log_connections = on', 'log_disconnections = on', and load "
            "'pgaudit' in shared_preload_libraries with pgaudit.log = 'ddl, role'."
        ),
    ),
    "PGCFG-012": RuleSpec(
        rule_id="PGCFG-012",
        title="Client-exposed env variable leaks Supabase service_role key or DB credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        description=(
            "Prefixing a Supabase service_role JWT, sb_secret_ key, or DATABASE_URL "
            "with NEXT_PUBLIC_, VITE_, REACT_APP_, PUBLIC_, NUXT_PUBLIC_, or "
            "EXPO_PUBLIC_ bundles full BYPASSRLS database credentials into browser JavaScript."
        ),
        remediation=(
            "Immediately rotate the leaked key, move server secrets to non-public "
            "server-only environment variables, and expose only the anon/publishable "
            "key to browser bundles."
        ),
    ),
    "PGCFG-013": RuleSpec(
        rule_id="PGCFG-013",
        title="Database connection URI uses weak or disabled TLS sslmode",
        severity="CRITICAL",
        cwe="CWE-295",
        description=(
            "Connection strings specifying sslmode=disable, allow, or prefer "
            "permit plaintext fallback or fail to authenticate the server certificate "
            "against active MITM attackers."
        ),
        remediation=(
            "Enforce 'sslmode=verify-full' (with pinned sslrootcert) on all "
            "production PostgreSQL connection strings."
        ),
    ),
    "PGCFG-014": RuleSpec(
        rule_id="PGCFG-014",
        title="Supabase config.toml weakens JWT verification or over-exposes schemas/anon",
        severity="HIGH",
        cwe="CWE-287",
        description=(
            "Disabling verify_jwt on Edge Functions, exposing internal schemas "
            "(auth, storage, pg_catalog, vault) in PostgREST schemas, or enabling "
            "anonymous sign-ins without compensating controls widens the attack surface."
        ),
        remediation=(
            "Keep verify_jwt = true unless an endpoint explicitly validates webhook "
            "HMAC signatures, restrict API schemas strictly to 'public' (or a "
            "dedicated 'api' schema), and disable enable_anonymous_sign_ins unless required."
        ),
    ),
    "PGCFG-015": RuleSpec(
        rule_id="PGCFG-015",
        title="postgresql.conf has weak ssl_ciphers or incomplete log_line_prefix traceability",
        severity="HIGH",
        cwe="CWE-327",
        description=(
            "Configuring weak TLS ciphers (RC4, DES, 3DES, MD5, NULL, EXPORT, aNULL) "
            "or omitting user (%u) / remote host (%h) / application (%a) tokens from "
            "log_line_prefix compromises cryptographic strength or forensic attribution."
        ),
        remediation=(
            "Use 'ssl_ciphers = ''HIGH:!aNULL:!MD5:!3DES:!RC4''' and set "
            "'log_line_prefix = ''%m [%p] %q%u@%d/%a %h '''."
        ),
    ),
}


LOOPBACK_ADDRS = {
    "127.0.0.1/32",
    "::1/128",
    "localhost",
    "127.0.0.1",
    "::1",
}

WIDE_CIDRS = {
    "0.0.0.0/0",
    "::/0",
    "all",
    "0.0.0.0",
}

CLIENT_PUBLIC_PREFIXES = (
    "NEXT_PUBLIC_",
    "VITE_",
    "REACT_APP_",
    "PUBLIC_",
    "NUXT_PUBLIC_",
    "EXPO_PUBLIC_",
    "GATSBY_",
)

WEAK_CIPHER_RE = re.compile(
    r"(?:^|[:+\s])(?:RC4|3DES|DES|MD5|EXPORT|EXP|NULL|aNULL|eNULL|ADH|AECDH)(?:$|[:+\s])",
    re.IGNORECASE,
)

INTERNAL_EXPOSED_SCHEMAS = {"auth", "storage", "vault", "pg_catalog", "realtime", "extensions"}


def _decode_jwt_role(token: str) -> Optional[str]:
    parts = token.strip().strip("'\"").split(".")
    if len(parts) != 3:
        return None
    payload = parts[1]
    pad = "=" * ((4 - len(payload) % 4) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(payload + pad).decode("utf-8", errors="ignore"))
        if isinstance(data, dict) and "role" in data:
            return str(data["role"]).lower()
    except Exception:
        return None
    return None


def _strip_hash_comment(line: str) -> str:
    """Strip # comments outside single/double quotes."""
    in_sq = False
    in_dq = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            return line[:idx]
    return line


def _unquote(val: str) -> str:
    v = val.strip()
    if len(v) >= 2 and ((v[0] == "'" and v[-1] == "'") or (v[0] == '"' and v[-1] == '"')):
        return v[1:-1]
    return v


class PgHbaConfigAuditor:
    """
    Deterministic auditor for pg_hba.conf, postgresql.conf, .env files, and Supabase config.toml.
    """

    def __init__(self) -> None:
        self.rules = CONFIG_RULES

    def _emit(
        self,
        findings: List[Finding],
        rule_id: str,
        file_path: str,
        line: int,
        message: str,
        snippet: str = "",
        col: int = 1,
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
                snippet=snippet.strip()[:200],
                category="config",
            )
        )

    def audit_pg_hba(self, text: str, file_path: str = "pg_hba.conf") -> List[Finding]:
        """Audit a pg_hba.conf file for PGCFG-001 through PGCFG-004."""
        findings: List[Finding] = []
        for lineno, raw_line in enumerate(text.splitlines(), start=1):
            clean = _strip_hash_comment(raw_line).strip()
            if not clean:
                continue
            tokens = clean.split()
            if len(tokens) < 4:
                continue

            conn_type = tokens[0].lower()
            if conn_type not in {
                "local",
                "host",
                "hostssl",
                "hostnossl",
                "hostgssenc",
                "hostnogssenc",
            }:
                continue

            db_field = tokens[1].lower()
            user_field = tokens[2].lower()

            if conn_type == "local":
                addr = "local"
                method = tokens[3].lower()
            else:
                if len(tokens) < 5:
                    continue
                addr = tokens[3].lower()
                # Check if token[4] is an IPv4 netmask (e.g. 255.255.255.0)
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", tokens[4]) and len(tokens) >= 6:
                    addr = f"{tokens[3]}/{tokens[4]}"
                    method = tokens[5].lower()
                else:
                    method = tokens[4].lower()

            # Explicit reject rules are defensive controls, never insecure findings
            if method == "reject":
                continue

            # PGCFG-001: trust auth
            if method == "trust":
                self._emit(
                    findings,
                    "PGCFG-001",
                    file_path,
                    lineno,
                    f"pg_hba rule ({conn_type} {db_field} {user_field} {addr}) uses 'trust' authentication.",
                    raw_line,
                )

            # PGCFG-002: password or md5 auth
            if method in {"password", "md5"}:
                self._emit(
                    findings,
                    "PGCFG-002",
                    file_path,
                    lineno,
                    f"pg_hba rule ({conn_type} {user_field} {addr}) uses weak '{method}' authentication.",
                    raw_line,
                )

            # PGCFG-003: non-TLS TCP rule on non-loopback address
            if conn_type in {"host", "hostnossl"} and addr not in LOOPBACK_ADDRS:
                self._emit(
                    findings,
                    "PGCFG-003",
                    file_path,
                    lineno,
                    (
                        f"pg_hba rule uses non-TLS '{conn_type}' on non-loopback address "
                        f"'{addr}' (must use 'hostssl')."
                    ),
                    raw_line,
                )

            # PGCFG-004: Remote superuser (postgres / all) login over wide CIDR or non-loopback host
            users = {u.strip() for u in user_field.split(",")}
            if conn_type != "local" and addr not in LOOPBACK_ADDRS:
                if "postgres" in users or ("all" in users and addr in WIDE_CIDRS):
                    self._emit(
                        findings,
                        "PGCFG-004",
                        file_path,
                        lineno,
                        (
                            f"pg_hba rule allows remote login for '{user_field}' from "
                            f"'{addr}' via '{method}'."
                        ),
                        raw_line,
                    )

        return findings

    def audit_postgresql_conf(self, text: str, file_path: str = "postgresql.conf") -> List[Finding]:
        """Audit a postgresql.conf file for PGCFG-005..PGCFG-011 and PGCFG-015."""
        findings: List[Finding] = []
        settings: Dict[str, Tuple[str, int, str]] = {}

        for lineno, raw_line in enumerate(text.splitlines(), start=1):
            clean = _strip_hash_comment(raw_line).strip()
            if not clean:
                continue
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_.]*)\s*(?:=|\s)\s*(.+)$", clean)
            if not m:
                continue
            key = m.group(1).lower()
            val = _unquote(m.group(2))
            settings[key] = (val, lineno, raw_line)

        if not settings:
            return findings

        # PGCFG-005: ssl = off
        if "ssl" in settings:
            val, ln, raw = settings["ssl"]
            if val.lower() in {"off", "false", "0", "no"}:
                self._emit(
                    findings,
                    "PGCFG-005",
                    file_path,
                    ln,
                    "TLS transport encryption is disabled (ssl = off).",
                    raw,
                )

        # PGCFG-006: ssl_min_protocol_version < TLSv1.3
        if "ssl_min_protocol_version" in settings:
            val, ln, raw = settings["ssl_min_protocol_version"]
            if val.upper() in {"TLSV1", "TLSV1.0", "TLSV1.1", "TLSV1.2", "SSLV3"}:
                self._emit(
                    findings,
                    "PGCFG-006",
                    file_path,
                    ln,
                    f"ssl_min_protocol_version is set to '{val}' instead of 'TLSv1.3'.",
                    raw,
                )

        # PGCFG-007: listen_addresses = '*'
        if "listen_addresses" in settings:
            val, ln, raw = settings["listen_addresses"]
            addrs = [a.strip() for a in val.split(",")]
            if "*" in addrs or "0.0.0.0" in addrs:
                self._emit(
                    findings,
                    "PGCFG-007",
                    file_path,
                    ln,
                    f"listen_addresses = '{val}' exposes PostgreSQL on all network interfaces.",
                    raw,
                )

        # PGCFG-008: password_encryption = md5
        if "password_encryption" in settings:
            val, ln, raw = settings["password_encryption"]
            if val.lower() in {"md5", "off", "false"}:
                self._emit(
                    findings,
                    "PGCFG-008",
                    file_path,
                    ln,
                    f"password_encryption = '{val}' instead of 'scram-sha-256'.",
                    raw,
                )

        # PGCFG-009: row_security = off
        if "row_security" in settings:
            val, ln, raw = settings["row_security"]
            if val.lower() in {"off", "false", "0", "no"}:
                self._emit(
                    findings,
                    "PGCFG-009",
                    file_path,
                    ln,
                    "row_security = off globally disables PostgreSQL Row-Level Security.",
                    raw,
                )

        # PGCFG-010: statement_timeout = 0 or idle_in_transaction_session_timeout = 0
        for tkey in ("statement_timeout", "idle_in_transaction_session_timeout"):
            if tkey in settings:
                val, ln, raw = settings[tkey]
                if re.match(r"^0(?:\s*(?:ms|s|min|h|d))?$", val.strip(), re.IGNORECASE):
                    self._emit(
                        findings,
                        "PGCFG-010",
                        file_path,
                        ln,
                        f"{tkey} = '{val}' disables timeout protection against runaway queries/locks.",
                        raw,
                    )

        # PGCFG-011: Missing connection logging or pgaudit
        if "log_connections" in settings and settings["log_connections"][0].lower() in {
            "off",
            "false",
            "0",
        }:
            _, ln, raw = settings["log_connections"]
            self._emit(
                findings,
                "PGCFG-011",
                file_path,
                ln,
                "log_connections = off disables session authentication audit logging.",
                raw,
            )
        if "log_disconnections" in settings and settings["log_disconnections"][0].lower() in {
            "off",
            "false",
            "0",
        }:
            _, ln, raw = settings["log_disconnections"]
            self._emit(
                findings,
                "PGCFG-011",
                file_path,
                ln,
                "log_disconnections = off disables session termination audit logging.",
                raw,
            )
        if "shared_preload_libraries" in settings:
            val, ln, raw = settings["shared_preload_libraries"]
            libs = {x.strip().lower() for x in val.split(",") if x.strip()}
            if "pgaudit" not in libs:
                self._emit(
                    findings,
                    "PGCFG-011",
                    file_path,
                    ln,
                    "shared_preload_libraries omits 'pgaudit' for structured DDL/DML audit logging.",
                    raw,
                )

        # PGCFG-015: Weak ssl_ciphers or incomplete log_line_prefix
        if "ssl_ciphers" in settings:
            val, ln, raw = settings["ssl_ciphers"]
            # Check positive (non-negated '!') weak cipher mentions
            positive_tokens = [tok for tok in re.split(r"[:\s]+", val) if tok and not tok.startswith("!")]
            if any(WEAK_CIPHER_RE.search(tok) for tok in positive_tokens):
                self._emit(
                    findings,
                    "PGCFG-015",
                    file_path,
                    ln,
                    f"ssl_ciphers ('{val}') includes weak or deprecated cipher suites.",
                    raw,
                )

        if "log_line_prefix" in settings:
            val, ln, raw = settings["log_line_prefix"]
            missing_tokens = [tok for tok in ("%u", "%h") if tok not in val]
            if missing_tokens:
                self._emit(
                    findings,
                    "PGCFG-015",
                    file_path,
                    ln,
                    (
                        f"log_line_prefix ('{val}') omits forensic actor tokens "
                        f"{', '.join(missing_tokens)}."
                    ),
                    raw,
                )

        return findings

    def audit_env(self, text: str, file_path: str = ".env") -> List[Finding]:
        """Audit .env / environment configuration files for PGCFG-012 and PGCFG-013."""
        findings: List[Finding] = []
        for lineno, raw_line in enumerate(text.splitlines(), start=1):
            clean = raw_line.strip()
            if not clean or clean.startswith("#"):
                continue
            if clean.startswith("export "):
                clean = clean[7:].strip()
            if "=" not in clean:
                continue
            key, raw_val = clean.split("=", 1)
            key = key.strip()
            val = _unquote(_strip_hash_comment(raw_val).strip())
            key_upper = key.upper()

            # PGCFG-012: Client-exposed env variable leaking service_role / sb_secret_ / DB URL
            is_client_public = any(key_upper.startswith(p) for p in CLIENT_PUBLIC_PREFIXES)
            if is_client_public:
                leaked_reason = None
                if "SERVICE_ROLE" in key_upper or "DATABASE_URL" in key_upper or "DB_PASSWORD" in key_upper:
                    leaked_reason = f"Client-public env '{key}' exposes privileged secret/credential"
                elif val.startswith("sb_secret_"):
                    leaked_reason = f"Client-public env '{key}' contains Supabase sb_secret_ key"
                elif _decode_jwt_role(val) == "service_role":
                    leaked_reason = f"Client-public env '{key}' embeds a Supabase service_role JWT"
                elif re.search(r"postgres(?:ql)?://[^/\s:]+:[^@\s]+@", val, re.IGNORECASE):
                    leaked_reason = f"Client-public env '{key}' embeds a PostgreSQL connection string with credentials"

                if leaked_reason:
                    self._emit(
                        findings,
                        "PGCFG-012",
                        file_path,
                        lineno,
                        f"{leaked_reason} to browser JavaScript bundles.",
                        f"{key}=<REDACTED>",
                    )

            # PGCFG-013: PostgreSQL URI with sslmode=disable/allow/prefer
            if re.search(r"postgres(?:ql)?://", val, re.IGNORECASE):
                m_ssl = re.search(r"[?&]sslmode=([A-Za-z-]+)", val, re.IGNORECASE)
                if m_ssl:
                    mode = m_ssl.group(1).lower()
                    if mode in {"disable", "allow", "prefer"}:
                        self._emit(
                            findings,
                            "PGCFG-013",
                            file_path,
                            lineno,
                            (
                                f"Connection URI in '{key}' specifies weak sslmode={mode} "
                                "(must use sslmode=verify-full)."
                            ),
                            f"{key}=postgres://***?sslmode={mode}",
                        )
                else:
                    # Missing sslmode on non-localhost host
                    if not re.search(r"@(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?/", val, re.IGNORECASE):
                        self._emit(
                            findings,
                            "PGCFG-013",
                            file_path,
                            lineno,
                            (
                                f"Remote PostgreSQL URI in '{key}' omits explicit "
                                "sslmode=verify-full parameter."
                            ),
                            f"{key}=postgres://***",
                        )

        return findings

    def audit_supabase_toml(self, text: str, file_path: str = "supabase/config.toml") -> List[Finding]:
        """Audit Supabase config.toml for PGCFG-014."""
        findings: List[Finding] = []
        current_section = ""

        for lineno, raw_line in enumerate(text.splitlines(), start=1):
            clean = _strip_hash_comment(raw_line).strip()
            if not clean:
                continue
            m_sec = re.match(r"^\[([^\]]+)\]$", clean)
            if m_sec:
                current_section = m_sec.group(1).strip().lower()
                continue
            if "=" not in clean:
                continue
            key, val_raw = clean.split("=", 1)
            key = key.strip().lower()
            val = val_raw.strip()

            # verify_jwt = false
            if key == "verify_jwt" and val.lower() == "false":
                self._emit(
                    findings,
                    "PGCFG-014",
                    file_path,
                    lineno,
                    f"Supabase function section '[{current_section}]' disables JWT verification (verify_jwt = false).",
                    raw_line,
                )

            # [api] schemas exposing internal schemas
            if current_section == "api" and key == "schemas":
                exposed = {
                    s.strip().strip("'\"").lower()
                    for s in val.strip("[]").split(",")
                    if s.strip()
                }
                bad = sorted(exposed & INTERNAL_EXPOSED_SCHEMAS)
                if bad:
                    self._emit(
                        findings,
                        "PGCFG-014",
                        file_path,
                        lineno,
                        f"Supabase [api] schemas exposes internal schema(s) over PostgREST: {', '.join(bad)}.",
                        raw_line,
                    )

            # enable_anonymous_sign_ins = true
            if key == "enable_anonymous_sign_ins" and val.lower() == "true":
                self._emit(
                    findings,
                    "PGCFG-014",
                    file_path,
                    lineno,
                    "Supabase auth enables anonymous sign-ins (enable_anonymous_sign_ins = true).",
                    raw_line,
                )

        return findings

    def audit_file(self, path: Path) -> List[Finding]:
        """Dispatch a configuration file to the appropriate parser by filename."""
        name = path.name.lower()
        text = path.read_text(encoding="utf-8", errors="replace")
        fp = str(path)

        if "pg_hba" in name:
            res = self.audit_pg_hba(text, fp)
        elif "postgresql" in name and name.endswith(".conf"):
            res = self.audit_postgresql_conf(text, fp)
        elif name == "config.toml" or name.endswith("supabase.toml"):
            res = self.audit_supabase_toml(text, fp)
        elif name == ".env" or name.startswith(".env.") or name.endswith(".env"):
            res = self.audit_env(text, fp)
        else:
            res = []

        res.sort(
            key=lambda f: (
                -SEVERITY_ORDER.get(f.severity, 0),
                f.file_path,
                f.line,
                f.rule_id,
            )
        )
        return res

    def audit_files(self, paths: Sequence[Path]) -> List[Finding]:
        findings: List[Finding] = []
        for p in sorted(paths):
            findings.extend(self.audit_file(p))
        findings.sort(
            key=lambda f: (
                -SEVERITY_ORDER.get(f.severity, 0),
                f.file_path,
                f.line,
                f.rule_id,
            )
        )
        return findings
