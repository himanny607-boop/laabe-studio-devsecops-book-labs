#!/usr/bin/env python3
"""PgBouncer pool & replica lag optimizer, edge bot-defense evaluator & micro-cent cost ledger."""
from __future__ import annotations

from typing import Any


class PgBouncerPoolAndReplicaLagOptimizer:
    """Computes PgBouncer connection multiplexing efficiency, replica health, and origin offload."""

    def evaluate_topology(
        self,
        shards: list[dict[str, Any]],
        max_lag_ms: float = 150.0,
    ) -> dict[str, Any]:
        if not shards or max_lag_ms <= 0:
            raise ValueError("Non-empty shards and positive max_lag_ms required")

        total_client_conns = 0
        total_server_conns = 0
        lagging_shards: list[str] = []
        saturated_shards: list[str] = []

        for sh in shards:
            name = str(sh.get("shard_name", "")).strip()
            clients = int(sh.get("client_connections", -1))
            servers = int(sh.get("server_connections", -1))
            active = int(sh.get("active_servers", -1))
            lag_ms = float(sh.get("replica_lag_p95_ms", -1.0))
            if not name or clients <= 0 or servers <= 0 or active < 0 or active > servers or lag_ms < 0:
                raise ValueError("Invalid PgBouncer/replica shard record")

            sat_pct = (active / servers) * 100.0
            if sat_pct > 75.0:
                saturated_shards.append(name)
            if lag_ms > max_lag_ms:
                lagging_shards.append(name)
            total_client_conns += clients
            total_server_conns += servers

        mux_ratio = round(total_client_conns / total_server_conns, 2)
        return {
            "shards_evaluated": len(shards),
            "total_client_connections": total_client_conns,
            "total_server_connections": total_server_conns,
            "multiplexing_ratio": mux_ratio,
            "lagging_shards": lagging_shards,
            "saturated_shards": saturated_shards,
            "topology_healthy": len(lagging_shards) == 0 and len(saturated_shards) == 0 and mux_ratio >= 5.0,
        }


class ApiBotDefenseAndWafChallengeEvaluator:
    """Evaluates edge bot interception efficiency, origin DB query protection, and false positives."""

    def evaluate_edge_shield(
        self,
        routes: list[dict[str, Any]],
        min_intercept_pct: float = 92.0,
    ) -> dict[str, Any]:
        if not routes or not (0.0 < min_intercept_pct <= 100.0):
            raise ValueError("Non-empty routes and valid min_intercept_pct required")

        total_bot_reqs = 0
        blocked_bot_reqs = 0
        db_queries_saved = 0
        fp_rates: list[float] = []
        weak_routes: list[str] = []

        for rt in routes:
            name = str(rt.get("route_name", "")).strip()
            bot_reqs = int(rt.get("bot_requests", -1))
            blocked = int(rt.get("blocked_at_edge", -1))
            fp_pct = float(rt.get("false_positive_pct", -1.0))
            q_per_req = int(rt.get("origin_queries_per_req", -1))
            if (
                not name
                or bot_reqs <= 0
                or blocked < 0
                or blocked > bot_reqs
                or not (0.0 <= fp_pct <= 100.0)
                or q_per_req < 0
            ):
                raise ValueError("Invalid API edge route telemetry record")

            intercept_pct = (blocked / bot_reqs) * 100.0
            if intercept_pct < min_intercept_pct or fp_pct > 0.5:
                weak_routes.append(name)
            total_bot_reqs += bot_reqs
            blocked_bot_reqs += blocked
            db_queries_saved += blocked * q_per_req
            fp_rates.append(fp_pct)

        overall_intercept = round((blocked_bot_reqs / total_bot_reqs) * 100.0, 2)
        max_fp = round(max(fp_rates), 3)
        return {
            "routes_audited": len(routes),
            "edge_intercept_pct": overall_intercept,
            "origin_db_queries_saved": db_queries_saved,
            "max_false_positive_pct": max_fp,
            "weak_routes": weak_routes,
            "shield_target_met": len(weak_routes) == 0 and overall_intercept >= min_intercept_pct,
        }


class DbAndEdgeCostAttributionLedger:
    """Allocates PostgreSQL + Edge WAF infrastructure spend in exact integer micro-cents."""

    def reconcile_costs(
        self,
        total_bill_usd: float,
        service_shares: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_bill_usd <= 0 or not service_shares:
            raise ValueError("Positive total_bill_usd and non-empty service_shares required")

        total_micro_cents = int(round(total_bill_usd * 1_000_000))
        total_units = sum(float(s.get("qps_weight", 0.0)) for s in service_shares)
        if total_units <= 0:
            raise ValueError("Total qps_weight must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, s in enumerate(service_shares):
            svc = str(s.get("service", "")).strip()
            weight = float(s.get("qps_weight", -1.0))
            if not svc or weight < 0:
                raise ValueError("Each service requires non-empty name and qps_weight >= 0")
            if idx < len(service_shares) - 1:
                share = int((weight / total_units) * total_micro_cents)
                allocations[svc] = allocations.get(svc, 0) + share
                allocated += share
            else:
                remainder = total_micro_cents - allocated
                allocations[svc] = allocations.get(svc, 0) + remainder
                allocated += remainder

        imbalance = total_micro_cents - sum(allocations.values())
        return {
            "total_micro_cents": total_micro_cents,
            "allocated_micro_cents": sum(allocations.values()),
            "imbalance_micro_cents": imbalance,
            "service_allocations_micro_cents": allocations,
            "reconciled": imbalance == 0,
        }
