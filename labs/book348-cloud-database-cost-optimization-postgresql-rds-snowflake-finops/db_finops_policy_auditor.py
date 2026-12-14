#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 348 Companion Lab (Lab #127) -- Cloud Database Cost Optimization Policy Auditor
18 deterministic FinOps-as-Code rules (DBFN001-DBFN018) covering PostgreSQL, AWS RDS, and Snowflake
with native OASIS SARIF 2.1.0 export. Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List

REQUIRED_FINOPS_TAGS = frozenset({"owner", "service", "env", "cost_center"})


@dataclass(frozen=True)
class FinOpsRule:
    rule_id: str
    title: str
    severity: str
    platform: str
    remediation: str


RULE_CATALOG: Dict[str, FinOpsRule] = {
    "DBFN001": FinOpsRule(
        "DBFN001", "PostgreSQL Dead-Tuple Bloat Ceiling (<= 15%)", "HIGH", "PostgreSQL",
        "Tune per-table autovacuum_vacuum_scale_factor <= 0.05 and run pg_repack on bloated relations.",
    ),
    "DBFN002": FinOpsRule(
        "DBFN002", "PostgreSQL Unused & Duplicate Index Elimination", "HIGH", "PostgreSQL",
        "Drop zero-scan and left-prefix redundant B-tree indexes to cut write amplification and storage cost.",
    ),
    "DBFN003": FinOpsRule(
        "DBFN003", "PostgreSQL Autovacuum Freeze & Wraparound Safety", "CRITICAL", "PostgreSQL",
        "Keep autovacuum enabled with max_xid_age_pct <= 50% and autovacuum_cost_limit >= 1000.",
    ),
    "DBFN004": FinOpsRule(
        "DBFN004", "PostgreSQL Temp-File Spill & Work_Mem Governance", "MEDIUM", "PostgreSQL",
        "Eliminate excessive temp-file spills (<= 512 MB/hr) by tuning work_mem and indexing sort/join keys.",
    ),
    "DBFN005": FinOpsRule(
        "DBFN005", "PostgreSQL Connection Pooling (PgBouncer / RDS Proxy)", "HIGH", "PostgreSQL / AWS RDS",
        "Route application pools through transaction-mode PgBouncer or RDS Proxy and keep idle connections <= 15%.",
    ),
    "DBFN006": FinOpsRule(
        "DBFN006", "AWS RDS Storage Migration from gp2 to gp3", "HIGH", "AWS RDS",
        "Migrate legacy gp2 volumes to gp3 to decouple IOPS from storage size and cut storage spend by 20%.",
    ),
    "DBFN007": FinOpsRule(
        "DBFN007", "AWS RDS Over-Provisioned IOPS & Compute Rightsizing", "HIGH", "AWS RDS",
        "Rightsize instances where P95 CPU < 20% or provisioned IOPS utilization < 25%.",
    ),
    "DBFN008": FinOpsRule(
        "DBFN008", "AWS RDS Graviton (arm64) & RI/Savings Coverage (>= 70%)", "MEDIUM", "AWS RDS",
        "Adopt Graviton3/4 instances (db.r7g/db.m7g/db.r8g) and cover >= 70% of steady-state hours with RIs.",
    ),
    "DBFN009": FinOpsRule(
        "DBFN009", "AWS RDS Non-Prod Multi-AZ & Idle Snapshot Waste", "MEDIUM", "AWS RDS",
        "Disable Multi-AZ on dev/staging clusters and purge unattached manual snapshots older than 30 days.",
    ),
    "DBFN010": FinOpsRule(
        "DBFN010", "AWS RDS Cross-AZ & NAT Egress Cost Control", "MEDIUM", "AWS RDS",
        "Co-locate read replicas and app tiers in matching AZs and enforce VPC Gateway/Interface endpoints.",
    ),
    "DBFN011": FinOpsRule(
        "DBFN011", "Snowflake Warehouse Auto-Suspend (<= 60s) & Auto-Resume", "CRITICAL", "Snowflake",
        "Configure AUTO_SUSPEND <= 60 seconds and AUTO_RESUME = TRUE on every virtual warehouse.",
    ),
    "DBFN012": FinOpsRule(
        "DBFN012", "Snowflake Warehouse Rightsizing & Idle Credit Ratio (<= 15%)", "HIGH", "Snowflake",
        "Downsize oversized warehouses where idle credit ratio > 15% or remote disk spilling > 5%.",
    ),
    "DBFN013": FinOpsRule(
        "DBFN013", "Snowflake Resource Monitor Hard Credit Caps", "CRITICAL", "Snowflake",
        "Attach Resource Monitors with notify at 75%, suspend at 95%, and suspend_immediate at 100%.",
    ),
    "DBFN014": FinOpsRule(
        "DBFN014", "Snowflake Statement Timeout & Runaway Query Guard", "HIGH", "Snowflake",
        "Enforce STATEMENT_TIMEOUT_IN_SECONDS <= 900 and STATEMENT_QUEUED_TIMEOUT_IN_SECONDS <= 300.",
    ),
    "DBFN015": FinOpsRule(
        "DBFN015", "Snowflake Micro-Partition Pruning & Clustering Efficiency", "HIGH", "Snowflake",
        "Maintain average partition pruning ratio >= 0.70 and clustering depth <= 4.0 on multi-TB tables.",
    ),
    "DBFN016": FinOpsRule(
        "DBFN016", "Snowflake Transient Tables & Time Travel Retention Hygiene", "MEDIUM", "Snowflake",
        "Use TRANSIENT tables with DATA_RETENTION_TIME_IN_DAYS <= 1 for staging/ETL schemas to avoid Fail-safe bloat.",
    ),
    "DBFN017": FinOpsRule(
        "DBFN017", "Multi-Engine FinOps Chargeback Tagging Completeness", "MEDIUM", "Cross-Platform",
        "Tag every RDS instance and Snowflake warehouse with owner, service, env, and cost_center.",
    ),
    "DBFN018": FinOpsRule(
        "DBFN018", "CI/CD Query Cost Regression Gate & Anomaly Circuit-Breaker", "HIGH", "Cross-Platform",
        "Enforce automated EXPLAIN/credit regression gates in CI/CD and daily anomaly alerting <= 20% drift.",
    ),
}


@dataclass
class FinOpsFinding:
    rule_id: str
    severity: str
    platform: str
    message: str
    path: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "platform": self.platform,
            "message": self.message,
            "path": self.path,
            "remediation": self.remediation,
        }


@dataclass
class FinOpsAuditReport:
    environment_id: str
    findings: List[FinOpsFinding] = field(default_factory=list)
    passed_rules: List[str] = field(default_factory=list)
    score: int = 100

    @property
    def compliant(self) -> bool:
        return len(self.findings) == 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "environment_id": self.environment_id,
            "compliant": self.compliant,
            "score": self.score,
            "finding_count": len(self.findings),
            "passed_count": len(self.passed_rules),
            "findings": [f.to_dict() for f in self.findings],
            "passed_rules": list(self.passed_rules),
        }

    def to_sarif(self) -> Dict[str, Any]:
        sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
        rules_sarif = [
            {
                "id": rid,
                "name": rule.title,
                "shortDescription": {"text": rule.title},
                "help": {"text": rule.remediation},
                "properties": {"severity": rule.severity, "platform": rule.platform},
            }
            for rid, rule in sorted(RULE_CATALOG.items())
        ]
        results = [
            {
                "ruleId": f.rule_id,
                "level": sev_map.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {"severity": f.severity, "platform": f.platform},
            }
            for f in self.findings
        ]
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "laabe-cloud-db-finops-auditor",
                            "version": "2027.1.0",
                            "informationUri": "https://laabe-studio.pages.dev/",
                            "rules": rules_sarif,
                        }
                    },
                    "results": results,
                }
            ],
        }


def build_hardened_reference_policy() -> Dict[str, Any]:
    """Return a 100% optimized 2027 PostgreSQL + AWS RDS + Snowflake FinOps baseline passing DBFN001-DBFN018."""
    return {
        "environment_id": "prod-data-platform-us-east-1",
        "postgresql": {
            "max_dead_tuple_pct": 6.4,
            "unused_index_count": 0,
            "duplicate_index_count": 0,
            "autovacuum_enabled": True,
            "max_xid_age_pct": 22.0,
            "autovacuum_cost_limit": 2000,
            "temp_spill_mb_per_hour": 120.0,
            "connection_pooler_enabled": True,
            "idle_connection_pct": 7.5,
        },
        "aws_rds": {
            "storage_type": "gp3",
            "p95_cpu_pct": 48.0,
            "provisioned_iops_utilization_pct": 54.0,
            "instance_family": "db.r8g.2xlarge",
            "is_graviton": True,
            "ri_coverage_pct": 82.0,
            "nonprod_multiaz_count": 0,
            "stale_manual_snapshots_over_30d": 0,
            "vpc_endpoints_enabled": True,
            "cross_az_egress_pct": 4.2,
        },
        "snowflake": {
            "warehouses": [
                {
                    "name": "WH_ANALYTICS_M",
                    "size": "MEDIUM",
                    "auto_suspend_seconds": 60,
                    "auto_resume": True,
                    "idle_credit_pct": 8.0,
                    "remote_spill_pct": 1.2,
                    "resource_monitor_attached": True,
                    "notify_pct": 75,
                    "suspend_pct": 95,
                    "suspend_immediate_pct": 100,
                    "statement_timeout_seconds": 600,
                    "queued_timeout_seconds": 180,
                },
                {
                    "name": "WH_ETL_S",
                    "size": "SMALL",
                    "auto_suspend_seconds": 45,
                    "auto_resume": True,
                    "idle_credit_pct": 6.5,
                    "remote_spill_pct": 0.5,
                    "resource_monitor_attached": True,
                    "notify_pct": 75,
                    "suspend_pct": 95,
                    "suspend_immediate_pct": 100,
                    "statement_timeout_seconds": 900,
                    "queued_timeout_seconds": 240,
                },
            ],
            "avg_partition_pruning_ratio": 0.84,
            "max_clustering_depth": 2.4,
            "staging_tables_transient": True,
            "staging_time_travel_days": 1,
        },
        "finops_governance": {
            "tags": {
                "owner": "platform-data-sre",
                "service": "ledger-analytics",
                "env": "prod",
                "cost_center": "CC-4410",
            },
            "ci_query_cost_gate_enabled": True,
            "daily_anomaly_threshold_pct": 15.0,
            "budget_circuit_breaker_enabled": True,
        },
    }


def clone_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    return copy.deepcopy(policy)


def _add_finding(findings: List[FinOpsFinding], rid: str, msg: str, path: str) -> None:
    r = RULE_CATALOG[rid]
    findings.append(FinOpsFinding(rid, r.severity, r.platform, msg, path, r.remediation))


def audit_db_finops_policy(policy: Dict[str, Any]) -> FinOpsAuditReport:
    env_id = str(policy.get("environment_id", "unknown-env"))
    findings: List[FinOpsFinding] = []
    failed = set()

    def fail(rid: str, msg: str, path: str) -> None:
        failed.add(rid)
        _add_finding(findings, rid, msg, path)

    pg = policy.get("postgresql", {})
    rds = policy.get("aws_rds", {})
    sf = policy.get("snowflake", {})
    gov = policy.get("finops_governance", {})

    # DBFN001
    if float(pg.get("max_dead_tuple_pct", 100.0)) > 15.0:
        fail("DBFN001", "PostgreSQL dead-tuple bloat exceeds 15% threshold", "policy.postgresql.max_dead_tuple_pct")

    # DBFN002
    if int(pg.get("unused_index_count", 0)) > 0 or int(pg.get("duplicate_index_count", 0)) > 0:
        fail("DBFN002", "Unused or duplicate PostgreSQL indexes detected", "policy.postgresql.unused_index_count")

    # DBFN003
    if not (pg.get("autovacuum_enabled") and float(pg.get("max_xid_age_pct", 100.0)) <= 50.0 and int(pg.get("autovacuum_cost_limit", 0)) >= 1000):
        fail("DBFN003", "PostgreSQL autovacuum/wraparound guard violated", "policy.postgresql.autovacuum_enabled")

    # DBFN004
    if float(pg.get("temp_spill_mb_per_hour", 9999.0)) > 512.0:
        fail("DBFN004", "PostgreSQL temp-file spill exceeds 512 MB/hr ceiling", "policy.postgresql.temp_spill_mb_per_hour")

    # DBFN005
    if not (pg.get("connection_pooler_enabled") and float(pg.get("idle_connection_pct", 100.0)) <= 15.0):
        fail("DBFN005", "Connection pooler required and idle connection ratio must be <= 15%", "policy.postgresql.connection_pooler_enabled")

    # DBFN006
    if str(rds.get("storage_type", "")) != "gp3":
        fail("DBFN006", f"AWS RDS storage_type should be 'gp3' (got '{rds.get('storage_type')}')", "policy.aws_rds.storage_type")

    # DBFN007
    if float(rds.get("p95_cpu_pct", 0.0)) < 20.0 or float(rds.get("provisioned_iops_utilization_pct", 0.0)) < 25.0:
        fail("DBFN007", "AWS RDS instance or provisioned IOPS is significantly over-provisioned", "policy.aws_rds.p95_cpu_pct")

    # DBFN008
    if not (rds.get("is_graviton") and float(rds.get("ri_coverage_pct", 0.0)) >= 70.0):
        fail("DBFN008", "AWS RDS must run Graviton arm64 with >= 70% RI/Savings Plan coverage", "policy.aws_rds.ri_coverage_pct")

    # DBFN009
    if int(rds.get("nonprod_multiaz_count", 0)) > 0 or int(rds.get("stale_manual_snapshots_over_30d", 0)) > 0:
        fail("DBFN009", "Non-prod Multi-AZ clusters or stale >30d manual snapshots detected", "policy.aws_rds.nonprod_multiaz_count")

    # DBFN010
    if not (rds.get("vpc_endpoints_enabled") and float(rds.get("cross_az_egress_pct", 100.0)) <= 10.0):
        fail("DBFN010", "VPC endpoints required and cross-AZ egress must stay <= 10%", "policy.aws_rds.cross_az_egress_pct")

    whs = sf.get("warehouses", [])
    # DBFN011
    if not whs or any(not (w.get("auto_resume") and 0 < int(w.get("auto_suspend_seconds", 9999)) <= 60) for w in whs):
        fail("DBFN011", "All Snowflake warehouses must enable AUTO_RESUME and AUTO_SUSPEND <= 60s", "policy.snowflake.warehouses")

    # DBFN012
    if not whs or any(float(w.get("idle_credit_pct", 100.0)) > 15.0 or float(w.get("remote_spill_pct", 100.0)) > 5.0 for w in whs):
        fail("DBFN012", "Snowflake warehouse idle credits > 15% or remote disk spill > 5%", "policy.snowflake.warehouses")

    # DBFN013
    if not whs or any(not (w.get("resource_monitor_attached") and int(w.get("notify_pct", 100)) <= 80 and int(w.get("suspend_pct", 100)) <= 95 and int(w.get("suspend_immediate_pct", 200)) <= 100) for w in whs):
        fail("DBFN013", "All Snowflake warehouses require Resource Monitor hard caps (notify<=80, suspend<=95, immediate<=100)", "policy.snowflake.warehouses")

    # DBFN014
    if not whs or any(int(w.get("statement_timeout_seconds", 99999)) > 900 or int(w.get("queued_timeout_seconds", 99999)) > 300 for w in whs):
        fail("DBFN014", "Snowflake statement timeout must be <= 900s and queued timeout <= 300s", "policy.snowflake.warehouses")

    # DBFN015
    if float(sf.get("avg_partition_pruning_ratio", 0.0)) < 0.70 or float(sf.get("max_clustering_depth", 99.0)) > 4.0:
        fail("DBFN015", "Snowflake pruning ratio < 0.70 or clustering depth > 4.0", "policy.snowflake.avg_partition_pruning_ratio")

    # DBFN016
    if not (sf.get("staging_tables_transient") and int(sf.get("staging_time_travel_days", 99)) <= 1):
        fail("DBFN016", "Snowflake staging tables must be TRANSIENT with Time Travel <= 1 day", "policy.snowflake.staging_tables_transient")

    # DBFN017
    tags = gov.get("tags", {})
    if any(not str(tags.get(k, "")).strip() for k in REQUIRED_FINOPS_TAGS):
        fail("DBFN017", "Missing required FinOps chargeback tags (owner, service, env, cost_center)", "policy.finops_governance.tags")

    # DBFN018
    if not (gov.get("ci_query_cost_gate_enabled") and gov.get("budget_circuit_breaker_enabled") and float(gov.get("daily_anomaly_threshold_pct", 100.0)) <= 20.0):
        fail("DBFN018", "CI query cost gate, budget circuit-breaker, and <=20% daily anomaly threshold required", "policy.finops_governance")

    passed_rules = [rid for rid in sorted(RULE_CATALOG.keys()) if rid not in failed]
    penalty = sum({"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}.get(f.severity, 5) for f in findings)
    score = max(0, 100 - penalty)
    return FinOpsAuditReport(environment_id=env_id, findings=findings, passed_rules=passed_rules, score=score)


if __name__ == "__main__":
    print(json.dumps(audit_db_finops_policy(build_hardened_reference_policy()).to_dict(), indent=2))
