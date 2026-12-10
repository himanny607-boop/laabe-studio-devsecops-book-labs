#!/usr/bin/env python3
"""
Snowflake RBAC Graph & Dynamic Data Masking Auditor
(LS-113 / SnowflakeRBACAndMaskingGuard Pro / tool_238).

Deterministic, zero-dependency Python 3.11+ security auditor covering 15 Snowflake
Cloud Data Warehouse Governance rules (SNWK-001 through SNWK-015):
  - SNWK-001: RBAC DAG transitive closure privilege-escalation path detection
              to ACCOUNTADMIN / SECURITYADMIN, cycle detection & ACCOUNTADMIN sprawl
  - SNWK-002: MANAGE GRANTS / APPLY MASKING POLICY / Separation-of-Duties drift
  - SNWK-003: PUBLIC role over-privilege & orphaned custom role hierarchy (not rolled up to SYSADMIN)
  - SNWK-004: Account-level Network Policy missing or overly broad CIDR (0.0.0.0/0)
  - SNWK-005: PrivateLink (AWS/Azure/GCP) enforcement & public endpoint lockout
  - SNWK-006: Human user MFA (EXT_AUTHN_DUO) / SSO & Password Policy hardening
  - SNWK-007: Service account RSA Key-Pair / OAuth2 authentication & key rotation hygiene
  - SNWK-008: Dynamic Data Masking (DDM) missing on PII / PCI sensitive columns
  - SNWK-009: Weak or bypassable DDM policy expressions (CURRENT_ROLE vs IS_ROLE_IN_SESSION, fail-open)
  - SNWK-010: Row Access Policy (RAP) missing or fail-open on multi-tenant / regulated tables
  - SNWK-011: Object Tagging & tag-based PII lineage governance
  - SNWK-012: Outbound Secure Data Sharing (raw tables vs SECURE VIEW) & Reader Account guardrails
  - SNWK-013: Storage Integration least-privilege prefix scoping & blocked locations
  - SNWK-014: Time-Travel / Fail-Safe retention bounds, TRANSIENT regulated tables & Tri-Secret Secure
  - SNWK-015: ACCESS_HISTORY / LOGIN_HISTORY lineage auditing & warehouse Resource Monitor caps

Supports structured JSON metadata snapshots AND raw Snowflake SQL DDL scripts.
Zero external dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "SnowflakeRBACAndMaskingGuard Pro"
TOOL_SKU = "LS-113"
TOOL_ID = "tool_238"
TOOL_VERSION = "1.0.0"

SEVERITY_ORDER = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEVERITY_WEIGHTS = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}

SYSTEM_ROLES = {"ORGADMIN", "ACCOUNTADMIN", "SECURITYADMIN", "USERADMIN", "SYSADMIN", "PUBLIC"}
PRIVILEGED_ROLES = {"ACCOUNTADMIN", "SECURITYADMIN", "ORGADMIN"}

PII_COLUMN_RE = re.compile(
    r"(^|_)(ssn|social_security|email|email_address|phone|mobile|pan|card_number|"
    r"credit_card|dob|date_of_birth|birth_date|salary|tax_id|tin|ein|national_id|"
    r"passport|iban|bank_account|routing_number|home_address|street_address)($|_)",
    re.IGNORECASE,
)

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "SNWK-001": {
        "id": "SNWK-001",
        "severity": "CRITICAL",
        "title": "RBAC DAG Privilege-Escalation Path to ACCOUNTADMIN/SECURITYADMIN or Role Cycle",
        "cwe": "CWE-269",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.2",
            "PCI-DSS-4.0-7.2.2",
            "NIST-SP-800-207-T4",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Remove all direct and transitive grants from custom/service roles to ACCOUNTADMIN "
            "and SECURITYADMIN, break any role grant cycles, restrict ACCOUNTADMIN to <= 2 break-glass "
            "humans, and never set ACCOUNTADMIN as a user's DEFAULT_ROLE."
        ),
    },
    "SNWK-002": {
        "id": "SNWK-002",
        "severity": "CRITICAL",
        "title": "Unauthorized MANAGE GRANTS Privilege or Masking Governance Separation-of-Duties Violation",
        "cwe": "CWE-269",
        "compliance": [
            "SOC2-CC6.3",
            "ISO27001-A.5.3",
            "PCI-DSS-4.0-7.2.1",
            "NIST-SP-800-207-T4",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Restrict MANAGE GRANTS strictly to SECURITYADMIN and separate APPLY MASKING POLICY / "
            "APPLY ROW ACCESS POLICY ownership into a dedicated DATA_GOVERNANCE_ADMIN role isolated from data consumers."
        ),
    },
    "SNWK-003": {
        "id": "SNWK-003",
        "severity": "HIGH",
        "title": "PUBLIC Role Over-Privilege or Orphaned Custom Role Hierarchy",
        "cwe": "CWE-276",
        "compliance": [
            "SOC2-CC6.3",
            "ISO27001-A.8.3",
            "PCI-DSS-4.0-7.2.2",
            "NIST-SP-800-207-T4",
        ],
        "remediation": (
            "Revoke all object and warehouse grants from the PUBLIC role and roll every functional "
            "custom role upward into SYSADMIN to maintain a clean, auditable RBAC DAG."
        ),
    },
    "SNWK-004": {
        "id": "SNWK-004",
        "severity": "CRITICAL",
        "title": "Missing Account-Level Network Policy or Unrestricted 0.0.0.0/0 Allow-List",
        "cwe": "CWE-284",
        "compliance": [
            "SOC2-CC6.6",
            "ISO27001-A.8.20",
            "PCI-DSS-4.0-1.3.1",
            "NIST-SP-800-207-T2",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Activate an account-level Snowflake Network Policy (and Network Rules) permitting only "
            "explicit corporate egress/VPN CIDRs and PrivateLink endpoints; forbid 0.0.0.0/0."
        ),
    },
    "SNWK-005": {
        "id": "SNWK-005",
        "severity": "HIGH",
        "title": "Cloud PrivateLink Not Enforced or Public Snowflake Endpoint Left Exposed",
        "cwe": "CWE-284",
        "compliance": [
            "SOC2-CC6.6",
            "ISO27001-A.8.20",
            "PCI-DSS-4.0-1.3.2",
            "NIST-SP-800-207-T2",
        ],
        "remediation": (
            "Enable AWS PrivateLink, Azure Private Link, or GCP Private Service Connect on Business "
            "Critical accounts and block direct public internet logins via Network Rules."
        ),
    },
    "SNWK-006": {
        "id": "SNWK-006",
        "severity": "CRITICAL",
        "title": "Human Users Missing MFA/SSO or Weak Account Password Policy",
        "cwe": "CWE-308",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.5",
            "PCI-DSS-4.0-8.4.2",
            "NIST-SP-800-207-T4",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Enforce federated SAML2/OIDC SSO plus Snowflake MFA (EXT_AUTHN_DUO=true) on all human "
            "identities and set PASSWORD_POLICY min_length >= 14, max_age_days <= 90, max_retries <= 5."
        ),
    },
    "SNWK-007": {
        "id": "SNWK-007",
        "severity": "HIGH",
        "title": "Service Account Using Static Password or Unrotated RSA Key-Pair",
        "cwe": "CWE-522",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.5",
            "PCI-DSS-4.0-8.6.1",
            "NIST-SP-800-207-T4",
        ],
        "remediation": (
            "Configure TYPE=SERVICE accounts with RSA 2048-bit+ key-pair authentication (rotating "
            "RSA_PUBLIC_KEY / RSA_PUBLIC_KEY_2 every <= 90 days) or External OAuth2, and unset static passwords."
        ),
    },
    "SNWK-008": {
        "id": "SNWK-008",
        "severity": "CRITICAL",
        "title": "Dynamic Data Masking (DDM) Missing on Sensitive PII/PCI Columns",
        "cwe": "CWE-200",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.11",
            "PCI-DSS-4.0-3.4.1",
            "NIST-SP-800-207-T1",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Attach column-level or tag-based Dynamic Data Masking policies to all PII, PCI, and "
            "confidential columns so unauthorized analysts see redacted/hashed values by default."
        ),
    },
    "SNWK-009": {
        "id": "SNWK-009",
        "severity": "HIGH",
        "title": "Weak or Bypassable Dynamic Data Masking (DDM) Policy Expression",
        "cwe": "CWE-863",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.11",
            "PCI-DSS-4.0-3.4.1",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Author DDM policies using IS_ROLE_IN_SESSION() (for role-hierarchy awareness), exclude "
            "PUBLIC/broad analyst roles from unmasked branches, and guarantee a fail-closed ELSE redaction clause."
        ),
    },
    "SNWK-010": {
        "id": "SNWK-010",
        "severity": "CRITICAL",
        "title": "Row Access Policy (RAP) Missing or Fail-Open on Multi-Tenant / Regulated Tables",
        "cwe": "CWE-284",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.3",
            "PCI-DSS-4.0-7.2.2",
            "NIST-SP-800-207-T1",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Attach a deterministic, fail-closed Row Access Policy backed by a protected entitlement "
            "mapping table and IS_ROLE_IN_SESSION() to every multi-tenant or regulated Snowflake table."
        ),
    },
    "SNWK-011": {
        "id": "SNWK-011",
        "severity": "HIGH",
        "title": "Missing Object Tagging or Tag-Based PII Masking Governance",
        "cwe": "CWE-693",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.5.12",
            "PCI-DSS-4.0-3.2.1",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Apply standardized Snowflake Object Tags (DATA_CLASSIFICATION, PII_CATEGORY) across "
            "sensitive columns/tables and bind tag-based masking policies via ALTER TAG ... SET MASKING POLICY."
        ),
    },
    "SNWK-012": {
        "id": "SNWK-012",
        "severity": "CRITICAL",
        "title": "Unrestricted Secure Data Sharing or Ungoverned Reader Account Exfiltration Risk",
        "cwe": "CWE-200",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.5.14",
            "PCI-DSS-4.0-3.5.1",
            "NIST-SP-800-207-T1",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Expose only SECURE VIEWs with row/column filtering through outbound Shares, allowlist "
            "consumer account identifiers, and enforce Network Policies and Resource Monitors on Reader Accounts."
        ),
    },
    "SNWK-013": {
        "id": "SNWK-013",
        "severity": "HIGH",
        "title": "Over-Permissive Storage Integration Location Scoping",
        "cwe": "CWE-732",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.3",
            "PCI-DSS-4.0-7.2.2",
            "NIST-SP-800-207-T4",
        ],
        "remediation": (
            "Scope STORAGE_ALLOWED_LOCATIONS to dedicated environment/table prefixes (forbid wildcard "
            "or bucket-root URIs), populate STORAGE_BLOCKED_LOCATIONS, and dedicate IAM roles per environment."
        ),
    },
    "SNWK-014": {
        "id": "SNWK-014",
        "severity": "MEDIUM",
        "title": "Time-Travel / Fail-Safe Retention Misconfiguration or Tri-Secret Secure Disabled",
        "cwe": "CWE-693",
        "compliance": [
            "SOC2-A1.2",
            "ISO27001-A.8.13",
            "PCI-DSS-4.0-3.5.1",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Set DATA_RETENTION_TIME_IN_DAYS between 7 and 90 for persistent production tables, "
            "avoid TRANSIENT tables for regulated records, and enable Tri-Secret Secure (CMK)."
        ),
    },
    "SNWK-015": {
        "id": "SNWK-015",
        "severity": "MEDIUM",
        "title": "Access History Lineage Monitoring or Warehouse Resource Monitor Guardrails Missing",
        "cwe": "CWE-778",
        "compliance": [
            "SOC2-CC7.2",
            "ISO27001-A.8.15",
            "PCI-DSS-4.0-10.2.1",
            "NIST-SP-800-207-T5",
        ],
        "remediation": (
            "Export SNOWFLAKE.ACCOUNT_USAGE.ACCESS_HISTORY and LOGIN_HISTORY continuously to SIEM, "
            "and bind every production warehouse to a RESOURCE_MONITOR with AUTO_SUSPEND <= 300s."
        ),
    },
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    resource: str
    detail: str
    remediation: str
    cwe: str
    compliance: list[str] = field(default_factory=list)
    tool: str = TOOL_NAME
    sku: str = TOOL_SKU
    line: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SnowflakeRBACGraph:
    """
    Directed role-inheritance graph for Snowflake RBAC analysis.

    In Snowflake:
      `GRANT ROLE child TO ROLE parent;`
    means `parent` inherits all privileges of `child`.
    We store directed edges `parent -> child` so BFS/DFS from a principal/role
    finds every privilege role transitively reachable (inherited).
    """

    def __init__(self, roles: list[dict[str, Any]], role_grants: list[dict[str, str]]) -> None:
        self.roles: set[str] = {str(r.get("name", "")).upper() for r in roles if r.get("name")}
        self.roles.update(SYSTEM_ROLES)
        # inherits[parent] = set of child roles whose privileges `parent` inherits
        self.inherits: dict[str, set[str]] = {r: set() for r in self.roles}
        # granted_to[child] = set of parent roles that inherit `child`
        self.granted_to: dict[str, set[str]] = {r: set() for r in self.roles}

        # Standard Snowflake system role hierarchy edges
        default_edges = [
            ("ACCOUNTADMIN", "SECURITYADMIN"),
            ("ACCOUNTADMIN", "SYSADMIN"),
            ("SECURITYADMIN", "USERADMIN"),
        ]
        for parent, child in default_edges:
            self.inherits.setdefault(parent, set()).add(child)
            self.granted_to.setdefault(child, set()).add(parent)

        for grant in role_grants:
            child = str(grant.get("role", "")).upper()
            parent = str(grant.get("granted_to_role", "")).upper()
            if not child or not parent:
                continue
            self.roles.add(child)
            self.roles.add(parent)
            self.inherits.setdefault(parent, set()).add(child)
            self.granted_to.setdefault(child, set()).add(parent)

    def shortest_inheritance_path(self, start_role: str, target_role: str) -> list[str] | None:
        """Return shortest inheritance chain [start_role, ..., target_role] if start_role inherits target_role."""
        start = start_role.upper()
        target = target_role.upper()
        if start == target:
            return [start]
        visited: set[str] = {start}
        queue: deque[list[str]] = deque([[start]])
        while queue:
            path = queue.popleft()
            curr = path[-1]
            for nxt in sorted(self.inherits.get(curr, set())):
                if nxt == target:
                    return path + [nxt]
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(path + [nxt])
        return None

    def transitive_closure(self, start_role: str) -> set[str]:
        """Return all roles transitively inherited by start_role (including itself)."""
        start = start_role.upper()
        visited: set[str] = {start}
        queue: deque[str] = deque([start])
        while queue:
            curr = queue.popleft()
            for nxt in self.inherits.get(curr, set()):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        return visited

    def rolls_up_to(self, child_role: str, ancestor_role: str) -> bool:
        """Check if ancestor_role transitively inherits child_role."""
        return child_role.upper() in self.transitive_closure(ancestor_role.upper())

    def detect_cycles(self) -> list[list[str]]:
        """Detect directed cycles in the RBAC inheritance graph via DFS."""
        state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
        stack: list[str] = []
        cycles: list[list[str]] = []

        def dfs(node: str) -> None:
            state[node] = 1
            stack.append(node)
            for nxt in sorted(self.inherits.get(node, set())):
                st = state.get(nxt, 0)
                if st == 1:
                    idx = stack.index(nxt)
                    cycles.append(stack[idx:] + [nxt])
                elif st == 0:
                    dfs(nxt)
            stack.pop()
            state[node] = 2

        for r in sorted(self.roles):
            if state.get(r, 0) == 0:
                dfs(r)
        return cycles


def parse_snowflake_ddl(sql_text: str) -> dict[str, Any]:
    """
    Deterministic Snowflake SQL DDL parser extracting roles, role grants,
    network policies, masking policies, row access policies, tables, shares,
    and storage integrations into the normalized catalog model.
    """
    snapshot: dict[str, Any] = {
        "account": {
            "name": "ddl-account",
            "tier": "BUSINESS_CRITICAL",
            "tri_secret_secure": True,
            "privatelink_enabled": True,
            "block_public_access": True,
            "access_history_exported": True,
            "login_history_alerting": True,
            "password_policy": {"min_length": 14, "max_age_days": 90, "max_retries": 5},
        },
        "roles": [],
        "role_grants": [],
        "privileges": [],
        "users": [],
        "network_policies": [],
        "masking_policies": [],
        "row_access_policies": [],
        "tables": [],
        "tags": [],
        "shares": [],
        "reader_accounts": [],
        "storage_integrations": [],
        "warehouses": [{"name": "PROD_WH", "resource_monitor": "PROD_RM", "auto_suspend_seconds": 120}],
    }

    role_names: set[str] = set()
    for m in re.finditer(r"CREATE\s+(?:OR\s+REPLACE\s+)?ROLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_]+)", sql_text, re.I):
        rn = m.group(1).upper()
        if rn not in role_names:
            role_names.add(rn)
            snapshot["roles"].append({"name": rn, "is_break_glass": False})

    for m in re.finditer(r"GRANT\s+ROLE\s+([A-Za-z0-9_]+)\s+TO\s+ROLE\s+([A-Za-z0-9_]+)", sql_text, re.I):
        child, parent = m.group(1).upper(), m.group(2).upper()
        for rn in (child, parent):
            if rn not in role_names and rn not in SYSTEM_ROLES:
                role_names.add(rn)
                snapshot["roles"].append({"name": rn, "is_break_glass": False})
        snapshot["role_grants"].append({"role": child, "granted_to_role": parent})

    for m in re.finditer(r"GRANT\s+([A-Z_ ]+?)\s+ON\s+(ACCOUNT|DATABASE|SCHEMA|TABLE|WAREHOUSE)[^;]*?\s+TO\s+ROLE\s+([A-Za-z0-9_]+)", sql_text, re.I):
        priv = re.sub(r"\s+", " ", m.group(1).strip().upper())
        obj_type = m.group(2).upper()
        role = m.group(3).upper()
        snapshot["privileges"].append({"role": role, "privilege": priv, "object_type": obj_type, "object_name": obj_type})

    for m in re.finditer(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?NETWORK\s+POLICY\s+([A-Za-z0-9_]+)\s+(.*?);",
        sql_text,
        re.I | re.S,
    ):
        pname = m.group(1).upper()
        body = m.group(2)
        allow_m = re.search(r"ALLOWED_IP_LIST\s*=\s*\(([^)]*)\)", body, re.I)
        ips = re.findall(r"'([^']+)'", allow_m.group(1)) if allow_m else []
        snapshot["network_policies"].append({
            "name": pname,
            "scope": "ACCOUNT",
            "active": True,
            "allowed_ip_list": ips,
        })

    for m in re.finditer(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?MASKING\s+POLICY\s+([A-Za-z0-9_.]+).*?\bAS\s*\([^)]*\)\s*RETURNS\s+[A-Za-z0-9_()]+\s*->\s*(.*?);",
        sql_text,
        re.I | re.S,
    ):
        snapshot["masking_policies"].append({
            "name": m.group(1).upper(),
            "body": m.group(2).strip(),
        })

    for m in re.finditer(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?ROW\s+ACCESS\s+POLICY\s+([A-Za-z0-9_.]+).*?\bAS\s*\([^)]*\)\s*RETURNS\s+BOOLEAN\s*->\s*(.*?);",
        sql_text,
        re.I | re.S,
    ):
        snapshot["row_access_policies"].append({
            "name": m.group(1).upper(),
            "body": m.group(2).strip(),
        })

    # Parse CREATE TABLE
    tables_by_name: dict[str, dict[str, Any]] = {}
    for m in re.finditer(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?(TRANSIENT\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_.]+)\s*\((.*?)\)(.*?);",
        sql_text,
        re.I | re.S,
    ):
        is_transient = bool(m.group(1))
        tname = m.group(2).upper()
        cols_raw = m.group(3)
        tail = m.group(4)
        ret_m = re.search(r"DATA_RETENTION_TIME_IN_DAYS\s*=\s*(\d+)", tail, re.I)
        retention = int(ret_m.group(1)) if ret_m else 14
        cols: list[dict[str, Any]] = []
        has_tenant = False
        for line in cols_raw.split(","):
            parts = line.strip().split()
            if not parts:
                continue
            cname = parts[0].strip('"')
            if cname.upper() in ("PRIMARY", "FOREIGN", "UNIQUE", "CONSTRAINT", "CHECK"):
                continue
            if cname.lower() == "tenant_id":
                has_tenant = True
            cols.append({
                "name": cname,
                "masking_policy": None,
                "tags": {},
            })
        t_obj = {
            "name": tname,
            "is_transient": is_transient,
            "is_regulated": True,
            "is_multi_tenant": has_tenant,
            "retention_days": retention,
            "row_access_policy": None,
            "tags": {"DATA_CLASSIFICATION": "CONFIDENTIAL"},
            "columns": cols,
        }
        tables_by_name[tname] = t_obj
        snapshot["tables"].append(t_obj)

    # Parse ALTER TABLE ... SET MASKING POLICY
    for m in re.finditer(
        r"ALTER\s+TABLE\s+([A-Za-z0-9_.]+)\s+MODIFY\s+COLUMN\s+([A-Za-z0-9_]+)\s+SET\s+MASKING\s+POLICY\s+([A-Za-z0-9_.]+)",
        sql_text,
        re.I,
    ):
        tname, cname, mp = m.group(1).upper(), m.group(2).lower(), m.group(3).upper()
        if tname in tables_by_name:
            for col in tables_by_name[tname]["columns"]:
                if col["name"].lower() == cname:
                    col["masking_policy"] = mp

    # Parse ALTER TABLE ... ADD ROW ACCESS POLICY
    for m in re.finditer(
        r"ALTER\s+TABLE\s+([A-Za-z0-9_.]+)\s+ADD\s+ROW\s+ACCESS\s+POLICY\s+([A-Za-z0-9_.]+)",
        sql_text,
        re.I,
    ):
        tname, rap = m.group(1).upper(), m.group(2).upper()
        if tname in tables_by_name:
            tables_by_name[tname]["row_access_policy"] = rap

    # Parse CREATE STORAGE INTEGRATION
    for m in re.finditer(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?STORAGE\s+INTEGRATION\s+([A-Za-z0-9_]+)\s+(.*?);",
        sql_text,
        re.I | re.S,
    ):
        iname = m.group(1).upper()
        body = m.group(2)
        allow_m = re.search(r"STORAGE_ALLOWED_LOCATIONS\s*=\s*\(([^)]*)\)", body, re.I)
        block_m = re.search(r"STORAGE_BLOCKED_LOCATIONS\s*=\s*\(([^)]*)\)", body, re.I)
        snapshot["storage_integrations"].append({
            "name": iname,
            "allowed_locations": re.findall(r"'([^']+)'", allow_m.group(1)) if allow_m else [],
            "blocked_locations": re.findall(r"'([^']+)'", block_m.group(1)) if block_m else [],
            "shared_across_envs": False,
        })

    return snapshot


class SnowflakeRBACMaskingAuditor:
    """Deterministic Snowflake RBAC Graph & Governance Auditor (SNWK-001..SNWK-015)."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.findings: list[Finding] = []
        self.graph = SnowflakeRBACGraph(
            config.get("roles", []) or [],
            config.get("role_grants", []) or [],
        )

    def _add(self, rule_id: str, resource: str, detail: str, line: int = 1) -> None:
        meta = RULE_CATALOG[rule_id]
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity=meta["severity"],
                title=meta["title"],
                resource=resource,
                detail=detail,
                remediation=meta["remediation"],
                cwe=meta["cwe"],
                compliance=list(meta["compliance"]),
                line=line,
            )
        )

    def audit(self) -> list[Finding]:
        self.findings = []
        self._check_snwk_001_rbac_dag_escalation()
        self._check_snwk_002_manage_grants_sod()
        self._check_snwk_003_public_and_orphan_roles()
        self._check_snwk_004_network_policy()
        self._check_snwk_005_privatelink()
        self._check_snwk_006_human_mfa_password_policy()
        self._check_snwk_007_service_account_auth()
        self._check_snwk_008_ddm_coverage()
        self._check_snwk_009_ddm_expression_strength()
        self._check_snwk_010_rap_coverage_and_strength()
        self._check_snwk_011_object_tagging_lineage()
        self._check_snwk_012_secure_data_sharing()
        self._check_snwk_013_storage_integration()
        self._check_snwk_014_time_travel_trisecret()
        self._check_snwk_015_access_history_resource_monitors()
        return self.findings

    def _account_name(self) -> str:
        return str((self.config.get("account") or {}).get("name", "snowflake-account"))

    def _check_snwk_001_rbac_dag_escalation(self) -> None:
        # 1. Cycle detection in role grant graph
        cycles = self.graph.detect_cycles()
        for cyc in cycles:
            self._add(
                "SNWK-001",
                f"rbac_cycle:{cyc[0]}",
                f"Circular RBAC role grant cycle detected: {' -> '.join(cyc)}.",
            )

        # 2. Custom role transitive escalation to ACCOUNTADMIN / SECURITYADMIN / ORGADMIN
        for role_obj in self.config.get("roles", []) or []:
            rname = str(role_obj.get("name", "")).upper()
            if not rname or rname in SYSTEM_ROLES or role_obj.get("is_break_glass", False):
                continue
            for target in ("ACCOUNTADMIN", "SECURITYADMIN", "ORGADMIN"):
                path = self.graph.shortest_inheritance_path(rname, target)
                if path:
                    self._add(
                        "SNWK-001",
                        f"role:{rname}",
                        f"Custom role '{rname}' transitively escalates to {target} via path: {' -> '.join(path)}.",
                    )

        # 3. User-level ACCOUNTADMIN sprawl, default_role=ACCOUNTADMIN, or service account escalation
        acct_admin_users: list[str] = []
        for user in self.config.get("users", []) or []:
            uname = str(user.get("name", "unnamed"))
            utype = str(user.get("type", "PERSON")).upper()
            def_role = str(user.get("default_role", "")).upper()
            assigned = [str(r).upper() for r in (user.get("roles", []) or [])]

            if def_role in ("ACCOUNTADMIN", "SECURITYADMIN"):
                self._add(
                    "SNWK-001",
                    f"user:{uname}",
                    f"User '{uname}' has '{def_role}' configured as DEFAULT_ROLE, violating least-privilege elevation.",
                )

            reaches_acct_admin = False
            for ar in assigned:
                path = self.graph.shortest_inheritance_path(ar, "ACCOUNTADMIN")
                if path:
                    reaches_acct_admin = True
                    if utype == "SERVICE":
                        self._add(
                            "SNWK-001",
                            f"service_user:{uname}",
                            f"Service user '{uname}' can escalate to ACCOUNTADMIN via {' -> '.join(path)}.",
                        )
            if reaches_acct_admin:
                acct_admin_users.append(uname)

        if len(acct_admin_users) > 2:
            self._add(
                "SNWK-001",
                f"account:{self._account_name()}",
                f"ACCOUNTADMIN sprawl detected: {len(acct_admin_users)} users can assume ACCOUNTADMIN ({', '.join(sorted(acct_admin_users))}); limit to <= 2 break-glass humans.",
            )

    def _check_snwk_002_manage_grants_sod(self) -> None:
        privileges = self.config.get("privileges", []) or []
        mask_admins: set[str] = set()
        data_consumers: set[str] = set()

        for p in privileges:
            role = str(p.get("role", "")).upper()
            priv = str(p.get("privilege", "")).upper()
            if priv == "MANAGE GRANTS" and role not in ("ACCOUNTADMIN", "SECURITYADMIN"):
                self._add(
                    "SNWK-002",
                    f"role:{role}",
                    f"Non-security role '{role}' holds global MANAGE GRANTS privilege, enabling arbitrary privilege escalation.",
                )
            if priv in ("APPLY MASKING POLICY", "APPLY ROW ACCESS POLICY"):
                mask_admins.add(role)
            if priv in ("SELECT", "ALL", "ALL PRIVILEGES") and str(p.get("object_type", "")).upper() in ("TABLE", "VIEW", "SCHEMA"):
                data_consumers.add(role)

        # Separation of duties: same custom role both applies masking policies and reads data tables
        for role in sorted(mask_admins & data_consumers):
            if role not in ("ACCOUNTADMIN", "SECURITYADMIN"):
                self._add(
                    "SNWK-002",
                    f"role:{role}",
                    f"Separation-of-Duties violation: role '{role}' holds both APPLY MASKING/ROW ACCESS POLICY and direct data SELECT privileges.",
                )

    def _check_snwk_003_public_and_orphan_roles(self) -> None:
        for p in self.config.get("privileges", []) or []:
            role = str(p.get("role", "")).upper()
            if role == "PUBLIC":
                self._add(
                    "SNWK-003",
                    f"role:PUBLIC->{p.get('object_name', 'object')}",
                    f"Privilege '{p.get('privilege')}' on {p.get('object_type')} '{p.get('object_name')}' granted to universal PUBLIC role.",
                )

        for role_obj in self.config.get("roles", []) or []:
            rname = str(role_obj.get("name", "")).upper()
            if not rname or rname in SYSTEM_ROLES or role_obj.get("is_governance_role", False) or role_obj.get("is_break_glass", False):
                continue
            if not self.graph.rolls_up_to(rname, "SYSADMIN"):
                self._add(
                    "SNWK-003",
                    f"role:{rname}",
                    f"Custom role '{rname}' is orphaned outside the SYSADMIN hierarchy (not transitively granted to SYSADMIN).",
                )

    def _check_snwk_004_network_policy(self) -> None:
        policies = self.config.get("network_policies", []) or []
        active_acct = [
            p for p in policies
            if str(p.get("scope", "ACCOUNT")).upper() == "ACCOUNT" and p.get("active", False)
        ]
        if not active_acct:
            self._add(
                "SNWK-004",
                f"account:{self._account_name()}",
                "No active account-level Snowflake Network Policy is enforced.",
            )
            return

        for pol in active_acct:
            pname = str(pol.get("name", "unnamed-policy"))
            allowed = [str(ip).strip() for ip in (pol.get("allowed_ip_list", []) or [])]
            if not allowed:
                self._add(
                    "SNWK-004",
                    f"network_policy:{pname}",
                    f"Account network policy '{pname}' has an empty ALLOWED_IP_LIST.",
                )
            for cidr in allowed:
                if cidr in ("0.0.0.0/0", "::/0", "*"):
                    self._add(
                        "SNWK-004",
                        f"network_policy:{pname}",
                        f"Account network policy '{pname}' permits unrestricted public CIDR '{cidr}'.",
                    )

    def _check_snwk_005_privatelink(self) -> None:
        acct = self.config.get("account", {}) or {}
        if not acct.get("privatelink_enabled", False) or not acct.get("block_public_access", False):
            self._add(
                "SNWK-005",
                f"account:{self._account_name()}",
                (
                    f"PrivateLink isolation incomplete (privatelink_enabled={acct.get('privatelink_enabled', False)}, "
                    f"block_public_access={acct.get('block_public_access', False)})."
                ),
            )

    def _check_snwk_006_human_mfa_password_policy(self) -> None:
        acct = self.config.get("account", {}) or {}
        pp = acct.get("password_policy", {}) or {}
        pp_issues: list[str] = []
        if int(pp.get("min_length", 0)) < 14:
            pp_issues.append(f"min_length={pp.get('min_length', 0)} (< 14)")
        if int(pp.get("max_age_days", 999)) > 90:
            pp_issues.append(f"max_age_days={pp.get('max_age_days', 999)} (> 90)")
        if int(pp.get("max_retries", 99)) > 5:
            pp_issues.append(f"max_retries={pp.get('max_retries', 99)} (> 5)")
        if pp_issues:
            self._add(
                "SNWK-006",
                f"password_policy:{self._account_name()}",
                "Weak account PASSWORD_POLICY: " + "; ".join(pp_issues) + ".",
            )

        for user in self.config.get("users", []) or []:
            utype = str(user.get("type", "PERSON")).upper()
            if utype != "PERSON":
                continue
            uname = str(user.get("name", "unnamed"))
            mfa = bool(user.get("mfa_enrolled", False))
            sso = bool(user.get("sso_enabled", False))
            has_pw = bool(user.get("has_password", False))
            if not mfa and not sso:
                self._add(
                    "SNWK-006",
                    f"user:{uname}",
                    f"Human user '{uname}' has neither MFA (EXT_AUTHN_DUO) nor federated SSO enabled.",
                )
            elif has_pw and not mfa:
                self._add(
                    "SNWK-006",
                    f"user:{uname}",
                    f"Human user '{uname}' retains a static Snowflake password without MFA enrollment.",
                )

    def _check_snwk_007_service_account_auth(self) -> None:
        for user in self.config.get("users", []) or []:
            utype = str(user.get("type", "PERSON")).upper()
            if utype != "SERVICE":
                continue
            uname = str(user.get("name", "unnamed-svc"))
            has_pw = bool(user.get("has_password", False))
            has_rsa = bool(user.get("has_rsa_public_key", False))
            has_oauth = bool(user.get("oauth_enabled", False))
            key_age = int(user.get("rsa_key_age_days", 0))
            issues: list[str] = []

            if has_pw:
                issues.append("static password enabled on SERVICE account")
            if not (has_rsa or has_oauth):
                issues.append("neither RSA key-pair nor OAuth2 configured")
            if has_rsa and key_age > 90:
                issues.append(f"RSA public key age={key_age} days (> 90-day rotation SLA)")

            if issues:
                self._add(
                    "SNWK-007",
                    f"service_user:{uname}",
                    f"Service account '{uname}' authentication weakness: " + "; ".join(issues) + ".",
                )

    def _check_snwk_008_ddm_coverage(self) -> None:
        tag_masked = {
            str(t.get("name", "")).upper()
            for t in (self.config.get("tags", []) or [])
            if t.get("masking_policy")
        }
        for tbl in self.config.get("tables", []) or []:
            tname = str(tbl.get("name", "unnamed-table"))
            for col in tbl.get("columns", []) or []:
                cname = str(col.get("name", ""))
                col_tags = {str(k).upper(): str(v).upper() for k, v in (col.get("tags", {}) or {}).items()}
                is_pii = bool(col.get("is_pii", False)) or bool(PII_COLUMN_RE.search(cname)) or any(
                    v in ("PII", "PCI", "CONFIDENTIAL", "RESTRICTED") for v in col_tags.values()
                )
                has_ddm = bool(col.get("masking_policy")) or bool(set(col_tags.keys()) & tag_masked)
                if is_pii and not has_ddm:
                    self._add(
                        "SNWK-008",
                        f"column:{tname}.{cname}",
                        f"Sensitive PII/PCI column '{tname}.{cname}' has no Dynamic Data Masking policy (direct or tag-based).",
                    )

    def _check_snwk_009_ddm_expression_strength(self) -> None:
        for mp in self.config.get("masking_policies", []) or []:
            mname = str(mp.get("name", "unnamed-ddm"))
            body = str(mp.get("body", ""))
            upper = body.upper()
            issues: list[str] = []

            if "CURRENT_ROLE()" in upper and "IS_ROLE_IN_SESSION" not in upper:
                issues.append("uses brittle CURRENT_ROLE() instead of hierarchy-aware IS_ROLE_IN_SESSION()")
            if "'PUBLIC'" in upper or '"PUBLIC"' in upper:
                issues.append("references PUBLIC role inside masking allow expression")
            if "ELSE" not in upper:
                issues.append("missing fail-closed ELSE redaction clause")
            if re.search(r"ELSE\s+VAL\b", upper) or re.search(r"THEN\s+VAL\b.*ELSE\s+VAL\b", upper, re.S):
                issues.append("ELSE branch returns unmasked raw value (fail-open)")

            if issues:
                self._add(
                    "SNWK-009",
                    f"masking_policy:{mname}",
                    f"Dynamic Data Masking policy '{mname}' flaw: " + "; ".join(issues) + ".",
                )

    def _check_snwk_010_rap_coverage_and_strength(self) -> None:
        rap_map = {str(r.get("name", "")).upper(): r for r in (self.config.get("row_access_policies", []) or [])}

        for tbl in self.config.get("tables", []) or []:
            tname = str(tbl.get("name", "unnamed-table"))
            if tbl.get("is_multi_tenant", False) and not tbl.get("row_access_policy"):
                self._add(
                    "SNWK-010",
                    f"table:{tname}",
                    f"Multi-tenant table '{tname}' has no Row Access Policy (RAP) attached.",
                )

        for rname, rap in rap_map.items():
            body = str(rap.get("body", ""))
            upper = body.upper()
            issues: list[str] = []
            if re.search(r"\bOR\s+TRUE\b|\bELSE\s+TRUE\b|^\s*TRUE\s*$", upper):
                issues.append("contains fail-open TRUE bypass clause")
            if "CURRENT_ROLE()" in upper and "IS_ROLE_IN_SESSION" not in upper:
                issues.append("uses brittle CURRENT_ROLE() instead of IS_ROLE_IN_SESSION()")
            if issues:
                self._add(
                    "SNWK-010",
                    f"row_access_policy:{rname}",
                    f"Row Access Policy '{rname}' weakness: " + "; ".join(issues) + ".",
                )

    def _check_snwk_011_object_tagging_lineage(self) -> None:
        tags = self.config.get("tags", []) or []
        has_tag_masking = any(t.get("masking_policy") for t in tags)
        regulated_tables = [t for t in (self.config.get("tables", []) or []) if t.get("is_regulated", False)]

        for tbl in regulated_tables:
            tname = str(tbl.get("name", "unnamed-table"))
            ttags = {str(k).upper(): v for k, v in (tbl.get("tags", {}) or {}).items()}
            if "DATA_CLASSIFICATION" not in ttags:
                self._add(
                    "SNWK-011",
                    f"table:{tname}",
                    f"Regulated table '{tname}' is missing required DATA_CLASSIFICATION Object Tag.",
                )

        if regulated_tables and not has_tag_masking:
            self._add(
                "SNWK-011",
                f"account:{self._account_name()}",
                "No tag-based Dynamic Data Masking policy configured to govern newly added PII columns automatically.",
            )

    def _check_snwk_012_secure_data_sharing(self) -> None:
        for share in self.config.get("shares", []) or []:
            sname = str(share.get("name", "unnamed-share"))
            issues: list[str] = []
            for obj in share.get("objects", []) or []:
                otype = str(obj.get("type", "")).upper()
                if otype == "TABLE":
                    issues.append(f"exposes raw base TABLE '{obj.get('name')}' instead of SECURE VIEW")
                elif otype == "VIEW" and not obj.get("is_secure", False):
                    issues.append(f"exposes non-secure VIEW '{obj.get('name')}' (definition visible to consumer)")
            if share.get("unverified_consumer_accounts", []):
                issues.append(f"unverified external consumer account(s): {', '.join(share['unverified_consumer_accounts'])}")
            if issues:
                self._add(
                    "SNWK-012",
                    f"share:{sname}",
                    f"Outbound Secure Data Share '{sname}' exfiltration risk: " + "; ".join(issues) + ".",
                )

        for reader in self.config.get("reader_accounts", []) or []:
            rname = str(reader.get("name", "unnamed-reader"))
            issues = []
            if not reader.get("network_policy"):
                issues.append("no Network Policy bound to Reader Account")
            if not reader.get("resource_monitor"):
                issues.append("no Resource Monitor quota cap on Reader Account")
            if issues:
                self._add(
                    "SNWK-012",
                    f"reader_account:{rname}",
                    f"Reader Account '{rname}' governance gap: " + "; ".join(issues) + ".",
                )

    def _check_snwk_013_storage_integration(self) -> None:
        for integ in self.config.get("storage_integrations", []) or []:
            iname = str(integ.get("name", "unnamed-integration"))
            allowed = [str(u).strip() for u in (integ.get("allowed_locations", []) or [])]
            blocked = integ.get("blocked_locations", []) or []
            issues: list[str] = []

            if not allowed:
                issues.append("STORAGE_ALLOWED_LOCATIONS is empty")
            for uri in allowed:
                if uri.endswith("*") or re.fullmatch(r"(s3|gcs|azure)://[^/]+/?", uri, re.I):
                    issues.append(f"overly broad bucket-root/wildcard location '{uri}' without prefix scoping")
            if not blocked:
                issues.append("STORAGE_BLOCKED_LOCATIONS is empty")
            if integ.get("shared_across_envs", False):
                issues.append("IAM role / Storage Integration shared across dev and prod environments")

            if issues:
                self._add(
                    "SNWK-013",
                    f"storage_integration:{iname}",
                    f"Storage Integration '{iname}' least-privilege violation: " + "; ".join(issues) + ".",
                )

    def _check_snwk_014_time_travel_trisecret(self) -> None:
        acct = self.config.get("account", {}) or {}
        if not acct.get("tri_secret_secure", False):
            self._add(
                "SNWK-014",
                f"account:{self._account_name()}",
                "Tri-Secret Secure (customer-managed KMS key composite encryption) is disabled.",
            )

        for tbl in self.config.get("tables", []) or []:
            tname = str(tbl.get("name", "unnamed-table"))
            if not tbl.get("is_regulated", False):
                continue
            ret = int(tbl.get("retention_days", 1))
            if tbl.get("is_transient", False):
                self._add(
                    "SNWK-014",
                    f"table:{tname}",
                    f"Regulated persistent table '{tname}' is TRANSIENT (zero 7-day Fail-safe protection).",
                )
            elif ret < 7 or ret > 90:
                self._add(
                    "SNWK-014",
                    f"table:{tname}",
                    f"Regulated table '{tname}' DATA_RETENTION_TIME_IN_DAYS={ret} outside safe [7..90] day window.",
                )

    def _check_snwk_015_access_history_resource_monitors(self) -> None:
        acct = self.config.get("account", {}) or {}
        issues: list[str] = []
        if not acct.get("access_history_exported", False):
            issues.append("ACCOUNT_USAGE.ACCESS_HISTORY column/object lineage not exported to SIEM")
        if not acct.get("login_history_alerting", False):
            issues.append("LOGIN_HISTORY anomaly alerting disabled")
        if issues:
            self._add(
                "SNWK-015",
                f"telemetry:{self._account_name()}",
                "Snowflake audit telemetry blind spot: " + "; ".join(issues) + ".",
            )

        for wh in self.config.get("warehouses", []) or []:
            wname = str(wh.get("name", "unnamed-wh"))
            wh_issues: list[str] = []
            if not wh.get("resource_monitor"):
                wh_issues.append("no RESOURCE_MONITOR attached")
            auto_susp = int(wh.get("auto_suspend_seconds", 0))
            if auto_susp <= 0 or auto_susp > 600:
                wh_issues.append(f"AUTO_SUSPEND={auto_susp}s (must be 1..600s)")
            if wh_issues:
                self._add(
                    "SNWK-015",
                    f"warehouse:{wname}",
                    f"Warehouse '{wname}' runaway-query/DoW guardrail gap: " + "; ".join(wh_issues) + ".",
                )


def calculate_risk_score(findings: list[Finding]) -> int:
    return min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings))


def audit_config(config: dict[str, Any]) -> dict[str, Any]:
    auditor = SnowflakeRBACMaskingAuditor(config)
    findings = auditor.audit()
    score = calculate_risk_score(findings)
    counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    return {
        "tool": TOOL_NAME,
        "sku": TOOL_SKU,
        "tool_id": TOOL_ID,
        "version": TOOL_VERSION,
        "risk_score": score,
        "finding_count": len(findings),
        "severity_counts": counts,
        "findings": [f.to_dict() for f in findings],
    }


def audit_file(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".sql":
        cfg = parse_snowflake_ddl(raw)
    else:
        cfg = json.loads(raw)
    return audit_config(cfg)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{TOOL_NAME} ({TOOL_SKU} / {TOOL_ID})")
    parser.add_argument("--input", required=True, help="Path to Snowflake JSON catalog snapshot or .sql DDL file")
    parser.add_argument("--json-out", help="Optional path to write JSON audit report")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Minimum severity that causes exit code 2 (default: HIGH)",
    )
    args = parser.parse_args(argv)

    report = audit_file(args.input)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    threshold = SEVERITY_ORDER[args.fail_on]
    if threshold > 0:
        for finding in report["findings"]:
            if SEVERITY_ORDER.get(finding["severity"], 0) >= threshold:
                return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
