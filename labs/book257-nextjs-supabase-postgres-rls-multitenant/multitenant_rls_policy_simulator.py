#!/usr/bin/env python3
"""
Book257 Zero-Dependency Lab — Module 2:
PostgreSQL Multi-Tenant RLS Policy Evaluator (PERMISSIVE/RESTRICTIVE, USING/WITH CHECK)
and PgBouncer Transaction-Pool Isolation Simulator.

Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

ROLE_RANK = {"viewer": 1, "member": 2, "admin": 3, "owner": 4}


@dataclass(frozen=True)
class JWTPrincipal:
    user_id: str
    pg_role: str  # anon | authenticated | service_role | table_owner
    app_tenant_id: str
    app_role: str = "member"
    aal: str = "aal1"
    user_metadata_spoof_tenant: str = ""
    bypass_rls: bool = False


@dataclass(frozen=True)
class RLSPolicy:
    name: str
    command: str  # ALL | SELECT | INSERT | UPDATE | DELETE
    mode: str  # PERMISSIVE | RESTRICTIVE
    roles: frozenset[str]
    using_fn: Callable[[JWTPrincipal, dict[str, Any]], bool] | None = None
    with_check_fn: Callable[[JWTPrincipal, dict[str, Any]], bool] | None = None


@dataclass
class RLSTable:
    name: str
    rls_enabled: bool = True
    rls_forced: bool = True
    policies: list[RLSPolicy] = field(default_factory=list)

    def _applicable(self, principal: JWTPrincipal, cmd: str) -> list[RLSPolicy]:
        out = []
        for p in self.policies:
            if p.command not in ("ALL", cmd):
                continue
            if "public" in p.roles or principal.pg_role in p.roles:
                out.append(p)
        return out

    def _eval_predicate(self, policies: list[RLSPolicy], principal: JWTPrincipal, row: dict[str, Any], check_kind: str) -> bool:
        perm = [p for p in policies if p.mode == "PERMISSIVE"]
        rest = [p for p in policies if p.mode == "RESTRICTIVE"]

        def _call(p: RLSPolicy) -> bool:
            fn = p.using_fn if check_kind == "USING" else (p.with_check_fn or p.using_fn)
            if fn is None:
                return True
            return bool(fn(principal, row))

        # PostgreSQL semantics: (ANY permissive passes) AND (ALL restrictive pass).
        # If no permissive policy exists when RLS is active, default DENY!
        if not perm:
            return False
        if not any(_call(p) for p in perm):
            return False
        if not all(_call(p) for p in rest):
            return False
        return True

    def can_access(
        self,
        principal: JWTPrincipal,
        cmd: str,
        existing_row: dict[str, Any] | None = None,
        new_row: dict[str, Any] | None = None,
    ) -> bool:
        cmd = cmd.upper()
        if cmd not in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            raise ValueError(f"Unsupported SQL command: {cmd}")
        if not self.rls_enabled:
            return True
        if principal.bypass_rls:
            return True
        if principal.pg_role == "table_owner" and not self.rls_forced:
            return True

        pols = self._applicable(principal, cmd)
        if cmd == "SELECT":
            assert existing_row is not None
            return self._eval_predicate(pols, principal, existing_row, "USING")
        if cmd == "DELETE":
            assert existing_row is not None
            return self._eval_predicate(pols, principal, existing_row, "USING")
        if cmd == "INSERT":
            assert new_row is not None
            return self._eval_predicate(pols, principal, new_row, "WITH_CHECK")
        # UPDATE requires USING on existing_row AND WITH CHECK on new_row
        assert existing_row is not None and new_row is not None
        return self._eval_predicate(pols, principal, existing_row, "USING") and self._eval_predicate(
            pols, principal, new_row, "WITH_CHECK"
        )


def build_hardened_b2b_table(name: str = "invoices", require_aal2_for_delete: bool = True) -> RLSTable:
    """Reference production multi-tenant table with RESTRICTIVE tenant barrier + RBAC."""
    policies = [
        RLSPolicy(
            name="restrictive_tenant_isolation",
            command="ALL",
            mode="RESTRICTIVE",
            roles=frozenset({"authenticated"}),
            using_fn=lambda u, r: bool(u.app_tenant_id) and r.get("tenant_id") == u.app_tenant_id,
            with_check_fn=lambda u, r: bool(u.app_tenant_id) and r.get("tenant_id") == u.app_tenant_id,
        ),
        RLSPolicy(
            name="permissive_tenant_read",
            command="SELECT",
            mode="PERMISSIVE",
            roles=frozenset({"authenticated"}),
            using_fn=lambda u, r: ROLE_RANK.get(u.app_role, 0) >= ROLE_RANK["viewer"]
            and r.get("tenant_id") == u.app_tenant_id,
        ),
        RLSPolicy(
            name="permissive_member_insert",
            command="INSERT",
            mode="PERMISSIVE",
            roles=frozenset({"authenticated"}),
            with_check_fn=lambda u, r: ROLE_RANK.get(u.app_role, 0) >= ROLE_RANK["member"]
            and r.get("tenant_id") == u.app_tenant_id,
        ),
        RLSPolicy(
            name="permissive_admin_update",
            command="UPDATE",
            mode="PERMISSIVE",
            roles=frozenset({"authenticated"}),
            using_fn=lambda u, r: ROLE_RANK.get(u.app_role, 0) >= ROLE_RANK["admin"]
            and r.get("tenant_id") == u.app_tenant_id,
            with_check_fn=lambda u, r: ROLE_RANK.get(u.app_role, 0) >= ROLE_RANK["admin"]
            and r.get("tenant_id") == u.app_tenant_id,
        ),
        RLSPolicy(
            name="permissive_owner_delete",
            command="DELETE",
            mode="PERMISSIVE",
            roles=frozenset({"authenticated"}),
            using_fn=lambda u, r: ROLE_RANK.get(u.app_role, 0) >= ROLE_RANK["owner"]
            and r.get("tenant_id") == u.app_tenant_id
            and (not require_aal2_for_delete or u.aal == "aal2"),
        ),
    ]
    return RLSTable(name=name, rls_enabled=True, rls_forced=True, policies=policies)


def run_cross_tenant_isolation_proof(
    table: RLSTable,
    principals: list[JWTPrincipal],
    rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Exhaustively test every (principal, row, command) pair for cross-tenant leakage."""
    leaks: list[dict[str, Any]] = []
    checks = 0
    for u in principals:
        if u.bypass_rls:
            continue
        for row in rows:
            is_foreign = row.get("tenant_id") != u.app_tenant_id
            for cmd in ("SELECT", "DELETE"):
                checks += 1
                allowed = table.can_access(u, cmd, existing_row=row)
                if is_foreign and allowed:
                    leaks.append({"user": u.user_id, "user_tenant": u.app_tenant_id, "row_tenant": row.get("tenant_id"), "cmd": cmd})
            checks += 1
            if is_foreign and table.can_access(u, "INSERT", new_row=row):
                leaks.append({"user": u.user_id, "user_tenant": u.app_tenant_id, "row_tenant": row.get("tenant_id"), "cmd": "INSERT"})
            # Cross-tenant UPDATE migration attempt (own row -> foreign tenant_id)
            if not is_foreign:
                for other_t in {r.get("tenant_id") for r in rows} - {u.app_tenant_id}:
                    checks += 1
                    mutated = dict(row, tenant_id=other_t)
                    if table.can_access(u, "UPDATE", existing_row=row, new_row=mutated):
                        leaks.append({"user": u.user_id, "user_tenant": u.app_tenant_id, "target_tenant": other_t, "cmd": "UPDATE_REASSIGN"})

    return {"isolated": len(leaks) == 0, "checks_executed": checks, "leak_count": len(leaks), "leaks": leaks}


class PgBouncerPoolSimulator:
    """Simulates PgBouncer transaction-mode backend reuse to catch set_config(..., false) leaks."""

    def __init__(self, pool_size: int = 2) -> None:
        if pool_size < 1:
            raise ValueError("pool_size must be >= 1")
        self.backends: list[dict[str, str]] = [{} for _ in range(pool_size)]
        self._cursor = 0

    def execute_transaction(
        self,
        *,
        tenant_id: str | None,
        is_local: bool,
        run_set_config: bool = True,
    ) -> dict[str, Any]:
        backend_idx = self._cursor % len(self.backends)
        self._cursor += 1
        session_gucs = self.backends[backend_idx]
        txn_gucs = dict(session_gucs)

        if run_set_config and tenant_id is not None:
            txn_gucs["app.tenant_id"] = tenant_id
            if not is_local:
                session_gucs["app.tenant_id"] = tenant_id

        observed_tenant = txn_gucs.get("app.tenant_id", "")
        leaked_from_prior = (not run_set_config or tenant_id is None) and bool(observed_tenant)
        return {
            "backend_idx": backend_idx,
            "observed_tenant": observed_tenant,
            "persisted_after_commit": session_gucs.get("app.tenant_id", ""),
            "cross_tenant_leak": leaked_from_prior,
        }
