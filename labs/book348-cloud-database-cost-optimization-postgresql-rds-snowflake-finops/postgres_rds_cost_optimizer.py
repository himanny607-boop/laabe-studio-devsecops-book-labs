#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 348 Companion Lab (Lab #127) -- PostgreSQL Query Plan / Index Bloat Analyzer & AWS RDS Rightsizing Advisor
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Tuple


@dataclass(frozen=True)
class IndexRecommendation:
    index_name: str
    reason: str
    estimated_storage_savings_gb: float


class PostgresPlanAndIndexAnalyzer:
    """Offline PostgreSQL EXPLAIN plan cost, sequential-scan, bloat, and redundant index analyzer."""

    def detect_redundant_and_unused_indexes(self, indexes: List[Dict[str, Any]]) -> List[IndexRecommendation]:
        recs: List[IndexRecommendation] = []
        # Detect unused indexes (idx_scan == 0 and non-unique/non-pk)
        for idx in indexes:
            if not idx.get("is_primary") and not idx.get("is_unique") and int(idx.get("idx_scan", 0)) == 0:
                recs.append(
                    IndexRecommendation(
                        index_name=str(idx["name"]),
                        reason="unused_zero_scans",
                        estimated_storage_savings_gb=round(float(idx.get("size_gb", 0.0)), 3),
                    )
                )

        # Detect left-prefix redundant B-tree indexes on the same table
        by_table: Dict[str, List[Dict[str, Any]]] = {}
        for idx in indexes:
            if idx.get("method", "btree") == "btree":
                by_table.setdefault(str(idx["table"]), []).append(idx)

        already = {r.index_name for r in recs}
        for table, t_idxs in by_table.items():
            for a in t_idxs:
                if a.get("is_primary") or a.get("is_unique") or a["name"] in already:
                    continue
                cols_a = tuple(a.get("columns", []))
                if not cols_a:
                    continue
                for b in t_idxs:
                    if a["name"] == b["name"]:
                        continue
                    cols_b = tuple(b.get("columns", []))
                    if len(cols_b) >= len(cols_a) and cols_b[: len(cols_a)] == cols_a:
                        if len(cols_b) > len(cols_a) or a["name"] > b["name"]:
                            recs.append(
                                IndexRecommendation(
                                    index_name=str(a["name"]),
                                    reason=f"left_prefix_redundant_of:{b['name']}",
                                    estimated_storage_savings_gb=round(float(a.get("size_gb", 0.0)), 3),
                                )
                            )
                            already.add(a["name"])
                            break
        return recs

    def analyze_explain_plan(self, plan_node: Dict[str, Any], large_table_rows: int = 100_000) -> Dict[str, Any]:
        """Recursively inspect a PostgreSQL EXPLAIN JSON node for expensive seq scans, sorts, and spills."""
        issues: List[str] = []
        total_cost = float(plan_node.get("Total Cost", 0.0))

        def walk(node: Dict[str, Any]) -> None:
            ntype = str(node.get("Node Type", ""))
            rows = int(node.get("Plan Rows", 0))
            if ntype == "Seq Scan" and rows >= large_table_rows:
                issues.append(f"large_seq_scan:{node.get('Relation Name', 'unknown')}:{rows}")
            if ntype == "Sort" and str(node.get("Sort Space Type", "")) == "Disk":
                issues.append(f"disk_sort_spill:{node.get('Sort Space Used', 0)}kB")
            if ntype == "Hash" and int(node.get("Hash Batches", 1)) > 1:
                issues.append(f"multi_batch_hash_spill:{node.get('Hash Batches')}batches")
            if ntype == "Nested Loop" and rows >= large_table_rows:
                issues.append(f"large_nested_loop:{rows}")
            for child in node.get("Plans", []):
                walk(child)

        walk(plan_node)
        return {
            "total_cost": round(total_cost, 2),
            "issue_count": len(issues),
            "issues": issues,
            "optimized": len(issues) == 0 and total_cost <= 50_000.0,
        }

    def estimate_bloat_reclaim_gb(self, table_size_gb: float, dead_tuple_pct: float) -> float:
        if table_size_gb <= 0 or dead_tuple_pct <= 5.0:
            return 0.0
        reclaimable_ratio = max(0.0, min(0.85, (dead_tuple_pct - 5.0) / 100.0))
        return round(table_size_gb * reclaimable_ratio, 3)


class RDSRightsizingAdvisor:
    """Calculates monthly USD savings from gp2->gp3, Graviton arm64, rightsizing, and 1yr/3yr RIs."""

    GP2_USD_PER_GB_MONTH = 0.115
    GP3_USD_PER_GB_MONTH = 0.080
    GP3_INCLUDED_IOPS = 3000
    GP3_EXTRA_IOPS_USD = 0.005  # per provisioned IOPS above 3000
    HOURS_PER_MONTH = 730.0

    def gp2_to_gp3_monthly_savings(self, allocated_gb: float, required_iops: int) -> Dict[str, float]:
        gp2_cost = allocated_gb * self.GP2_USD_PER_GB_MONTH
        extra_iops = max(0, required_iops - self.GP3_INCLUDED_IOPS)
        gp3_cost = (allocated_gb * self.GP3_USD_PER_GB_MONTH) + (extra_iops * self.GP3_EXTRA_IOPS_USD)
        savings = round(gp2_cost - gp3_cost, 2)
        return {
            "gp2_monthly_usd": round(gp2_cost, 2),
            "gp3_monthly_usd": round(gp3_cost, 2),
            "monthly_savings_usd": savings,
            "annual_savings_usd": round(savings * 12.0, 2),
        }

    def compute_optimization_plan(
        self,
        hourly_on_demand_usd: float,
        p95_cpu_pct: float,
        currently_graviton: bool,
        multi_az: bool,
        is_production: bool,
        ri_term_years: int = 1,
    ) -> Dict[str, Any]:
        if hourly_on_demand_usd <= 0:
            raise ValueError("hourly_on_demand_usd must be positive")
        if ri_term_years not in (0, 1, 3):
            raise ValueError("ri_term_years must be 0, 1, or 3")

        base_monthly = hourly_on_demand_usd * self.HOURS_PER_MONTH * (2.0 if multi_az else 1.0)
        new_hourly = hourly_on_demand_usd
        actions: List[str] = []

        if p95_cpu_pct < 20.0:
            new_hourly *= 0.50
            actions.append("downsize_one_instance_step")
        elif p95_cpu_pct < 35.0:
            new_hourly *= 0.75
            actions.append("rightsize_compute_tier")

        if not currently_graviton:
            new_hourly *= 0.85  # ~15% Graviton price-performance advantage
            actions.append("migrate_to_graviton_arm64")

        target_multiaz = multi_az
        if multi_az and not is_production:
            target_multiaz = False
            actions.append("disable_nonprod_multiaz")

        ri_discount = {0: 0.0, 1: 0.34, 3: 0.55}[ri_term_years]
        if ri_discount > 0:
            new_hourly *= (1.0 - ri_discount)
            actions.append(f"apply_{ri_term_years}yr_reserved_instance")

        opt_monthly = new_hourly * self.HOURS_PER_MONTH * (2.0 if target_multiaz else 1.0)
        monthly_savings = round(base_monthly - opt_monthly, 2)
        savings_pct = round((monthly_savings / base_monthly) * 100.0, 2) if base_monthly else 0.0

        return {
            "baseline_monthly_usd": round(base_monthly, 2),
            "optimized_monthly_usd": round(opt_monthly, 2),
            "monthly_savings_usd": monthly_savings,
            "annual_savings_usd": round(monthly_savings * 12.0, 2),
            "savings_pct": savings_pct,
            "actions": actions,
        }
