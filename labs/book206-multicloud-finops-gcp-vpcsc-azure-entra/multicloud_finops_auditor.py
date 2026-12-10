#!/usr/bin/env python3
"""
Multi-Cloud FinOps Cost Governance & Savings Quantification Auditor
===================================================================
Pillar I of Book206_EN (aligned with LS-120 ($129) / tool_253).

Deterministic, zero-dependency Python 3.11+ static auditor implementing
15 FinOps rules (FINOPS-001 through FINOPS-015) across AWS, GCP, Azure,
and Kubernetes manifests, plus a FinOpsSavingsLedger quantifying monthly
waste, annualized savings (USD), effort tier, payback days, provider/category
breakdowns, and FinOps FOCUS 1.0 normalized CSV/JSON export.

Supported native formats:
  - Normalized FinOps inventory JSON (.json)
  - Terraform HCL (.tf)
  - Kubernetes Deployment/StatefulSet/DaemonSet YAML (.yaml / .yml)

Usage:
  PYTHONDONTWRITEBYTECODE=1 python3 -B multicloud_finops_auditor.py \
      --target ./finops_inventory --focus-csv focus_1_0.csv --json report.json
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "MultiCloudFinOpsAuditor"
TOOL_VERSION = "1.0.0"

REQUIRED_FINOPS_TAGS = ("cost_center", "owner", "env", "service")

# Effort tier metadata: (effort_tier, default_payback_days)
RULE_EFFORT_MAP: dict[str, tuple[str, int]] = {
    "FINOPS-001": ("LOW", 3),
    "FINOPS-002": ("MEDIUM", 14),
    "FINOPS-003": ("LOW", 10),
    "FINOPS-004": ("MEDIUM", 21),
    "FINOPS-005": ("LOW", 7),
    "FINOPS-006": ("LOW", 5),
    "FINOPS-007": ("LOW", 2),
    "FINOPS-008": ("LOW", 7),
    "FINOPS-009": ("MEDIUM", 18),
    "FINOPS-010": ("LOW", 5),
    "FINOPS-011": ("LOW", 7),
    "FINOPS-012": ("MEDIUM", 15),
    "FINOPS-013": ("LOW", 2),
    "FINOPS-014": ("LOW", 4),
    "FINOPS-015": ("HIGH", 30),
}

RULE_CATEGORIES: dict[str, str] = {
    "FINOPS-001": "Storage",
    "FINOPS-002": "Compute",
    "FINOPS-003": "Commitments",
    "FINOPS-004": "Networking",
    "FINOPS-005": "Analytics",
    "FINOPS-006": "Storage",
    "FINOPS-007": "Storage",
    "FINOPS-008": "Governance",
    "FINOPS-009": "Kubernetes",
    "FINOPS-010": "Scheduling",
    "FINOPS-011": "Observability",
    "FINOPS-012": "Modernization",
    "FINOPS-013": "Networking",
    "FINOPS-014": "Governance",
    "FINOPS-015": "AI_And_Egress",
}

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "FINOPS-001": {
        "title": "Unattached / Orphaned Block Storage Volumes",
        "severity": "HIGH",
        "compliance": ["FinOps FOCUS 1.0", "ISO 27001:2022 A.8.10", "SOC 2 CC7.2"],
        "remediation": (
            "Snapshot final state if required for compliance, then delete unattached AWS EBS, "
            "GCP Persistent Disks, and Azure Managed Disks via automated lifecycle sweeps."
        ),
    },
    "FINOPS-002": {
        "title": "Idle or Over-Provisioned Compute / GPU Instances",
        "severity": "HIGH",
        "compliance": ["FinOps FOCUS 1.0", "NIST SP 800-207"],
        "remediation": (
            "Rightsize instances where CPU P95 < 15% and Memory P95 < 25% to one or two SKU tiers "
            "lower, or migrate idle GPU nodes to scale-to-zero inference endpoints."
        ),
    },
    "FINOPS-003": {
        "title": "Missing RI / Savings Plans / CUD / Azure Reservations Coverage",
        "severity": "HIGH",
        "compliance": ["FinOps FOCUS 1.0"],
        "remediation": (
            "Establish >= 65% commitment coverage on steady-state compute using 1-year or 3-year "
            "AWS Compute Savings Plans, GCP Flexible CUDs, and Azure Savings Plans / Reservations."
        ),
    },
    "FINOPS-004": {
        "title": "Excessive NAT Gateway / Cross-AZ / Cross-Region Egress Charges",
        "severity": "HIGH",
        "compliance": ["FinOps FOCUS 1.0", "SOC 2 CC6.6"],
        "remediation": (
            "Deploy AWS VPC Gateway Endpoints (S3/DynamoDB), Interface PrivateLink, GCP Private "
            "Service Connect, and Azure Private Endpoints to bypass NAT data-processing fees."
        ),
    },
    "FINOPS-005": {
        "title": "Uncapped BigQuery On-Demand Full-Table Scans ($6.25/TiB)",
        "severity": "CRITICAL",
        "compliance": ["FinOps FOCUS 1.0", "SOC 2 CC6.1"],
        "remediation": (
            "Enforce require_partition_filter = true on large tables, set maximum_bytes_billed "
            "guardrails, and migrate high-volume analytical projects to BigQuery Editions Autoscaling Slots."
        ),
    },
    "FINOPS-006": {
        "title": "Missing Object Storage Lifecycle Tiering & Multipart Upload Abort",
        "severity": "MEDIUM",
        "compliance": ["FinOps FOCUS 1.0", "ISO 27001:2022 A.8.10"],
        "remediation": (
            "Enable S3 Intelligent-Tiering / Lifecycle transitions, GCS Autoclass, or Azure Blob "
            "Cool/Archive policies alongside 7-day abort-incomplete-multipart-upload rules."
        ),
    },
    "FINOPS-007": {
        "title": "Zombie Snapshots, Aged AMIs & Unreferenced Container Image Digests (> 90 Days)",
        "severity": "MEDIUM",
        "compliance": ["FinOps FOCUS 1.0", "ISO 27001:2022 A.8.10"],
        "remediation": (
            "Apply automated retention policies deleting snapshots/AMIs older than 90 days without "
            "active references and configure ECR/Artifact Registry/ACR untagged digest cleanup."
        ),
    },
    "FINOPS-008": {
        "title": "Missing Mandatory FinOps Allocation Tags Breaking FOCUS 1.0 Chargeback",
        "severity": "HIGH",
        "compliance": ["FinOps FOCUS 1.0", "SOC 2 CC6.1", "ISO 27001:2022 A.5.9"],
        "remediation": (
            "Enforce mandatory tags (cost_center, owner, env, service) via Terraform/OPA gates, "
            "AWS Tag Policies, GCP Org Policy labels, and Azure Policy tag inheritance."
        ),
    },
    "FINOPS-009": {
        "title": "Kubernetes Workload Over-Requesting & Missing Spot/Autoscaling Pools",
        "severity": "HIGH",
        "compliance": ["FinOps FOCUS 1.0"],
        "remediation": (
            "Rightsize pod CPU/memory requests to P95 + 20% headroom, deploy VPA/Karpenter or "
            "GKE/AKS Cluster Autoscaler, and schedule stateless workloads on Spot/Preemptible pools."
        ),
    },
    "FINOPS-010": {
        "title": "Non-Production Databases & Clusters Running 24x7 Without Off-Hours Scheduling",
        "severity": "MEDIUM",
        "compliance": ["FinOps FOCUS 1.0"],
        "remediation": (
            "Schedule dev/staging RDS, Cloud SQL, Azure SQL, and non-prod K8s node pools to stop "
            "during nights and weekends (~128 idle hours/week = ~76% compute reduction)."
        ),
    },
    "FINOPS-011": {
        "title": "Uncapped Observability Log Ingestion & Infinite Retention",
        "severity": "MEDIUM",
        "compliance": ["FinOps FOCUS 1.0", "SOC 2 CC7.2", "PCI-DSS 4.0 Req 10.5"],
        "remediation": (
            "Configure CloudWatch/Cloud Logging/Azure Monitor exclusion filters for noisy debug "
            "logs, cap hot retention to 30-90 days, and route compliance archives to cold object storage."
        ),
    },
    "FINOPS-012": {
        "title": "Legacy Generation Compute Instances & Block Storage (gp2/m5/Dv3)",
        "severity": "MEDIUM",
        "compliance": ["FinOps FOCUS 1.0"],
        "remediation": (
            "Migrate AWS EBS gp2 to gp3 (~20% cheaper with 3,000 IOPS baseline), move x86 m5/c5 "
            "to Graviton m7g/c7g or m6i/m7i, and upgrade Azure Dv3/Ev3 to Dv5/Ev5."
        ),
    },
    "FINOPS-013": {
        "title": "Idle Load Balancers & Unassociated Static Public/Elastic IPs",
        "severity": "MEDIUM",
        "compliance": ["FinOps FOCUS 1.0", "SOC 2 CC6.6"],
        "remediation": (
            "Decommission ALBs/NLBs/GCP LBs/Azure LBs with zero healthy targets or zero active "
            "connections over 14 days and release unassociated IPv4 Elastic/Static IPs."
        ),
    },
    "FINOPS-014": {
        "title": "Missing Programmatic Budget Alerts & Cost Anomaly Detection",
        "severity": "HIGH",
        "compliance": ["FinOps FOCUS 1.0", "SOC 2 CC7.2"],
        "remediation": (
            "Configure AWS Cost Anomaly Detection + Budgets, GCP Billing Budgets with Pub/Sub "
            "webhooks, and Azure Cost Management anomaly alerts firing at 80% and 100% forecasted spend."
        ),
    },
    "FINOPS-015": {
        "title": "Multi-Cloud Egress Arbitrage & Idle AI/LLM GPU Inference Waste",
        "severity": "CRITICAL",
        "compliance": ["FinOps FOCUS 1.0", "ISO 27001:2022 A.8.6"],
        "remediation": (
            "Co-locate analytics/LLM inference near data gravity, enable prompt caching and token "
            "quotas, and replace idle 24x7 provisioned GPU endpoints with autoscaled or batched queues."
        ),
    },
}


@dataclass
class FinOpsFinding:
    rule_id: str
    title: str
    severity: str
    provider: str
    category: str
    resource: str
    file_path: str
    line: int
    message: str
    monthly_waste_usd: float
    annualized_savings_usd: float
    effort_tier: str
    payback_days: int
    remediation: str
    compliance: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FinOpsSavingsLedger:
    """Deterministic FOCUS 1.0 aligned FinOps savings quantification ledger."""

    total_monthly_waste_usd: float = 0.0
    total_annualized_savings_usd: float = 0.0
    finding_count: int = 0
    by_provider_monthly_usd: dict[str, float] = field(default_factory=dict)
    by_provider_annual_usd: dict[str, float] = field(default_factory=dict)
    by_category_monthly_usd: dict[str, float] = field(default_factory=dict)
    by_category_annual_usd: dict[str, float] = field(default_factory=dict)
    by_effort_tier_annual_usd: dict[str, float] = field(default_factory=dict)
    weighted_avg_payback_days: float = 0.0
    focus_records: list[dict[str, Any]] = field(default_factory=list)

    def add_finding(self, finding: FinOpsFinding) -> None:
        m = round(max(0.0, float(finding.monthly_waste_usd)), 2)
        a = round(max(0.0, float(finding.annualized_savings_usd)), 2)
        self.finding_count += 1
        self.total_monthly_waste_usd = round(self.total_monthly_waste_usd + m, 2)
        self.total_annualized_savings_usd = round(self.total_annualized_savings_usd + a, 2)

        prov = finding.provider.lower()
        self.by_provider_monthly_usd[prov] = round(
            self.by_provider_monthly_usd.get(prov, 0.0) + m, 2
        )
        self.by_provider_annual_usd[prov] = round(
            self.by_provider_annual_usd.get(prov, 0.0) + a, 2
        )

        cat = finding.category
        self.by_category_monthly_usd[cat] = round(
            self.by_category_monthly_usd.get(cat, 0.0) + m, 2
        )
        self.by_category_annual_usd[cat] = round(
            self.by_category_annual_usd.get(cat, 0.0) + a, 2
        )

        eff = finding.effort_tier
        self.by_effort_tier_annual_usd[eff] = round(
            self.by_effort_tier_annual_usd.get(eff, 0.0) + a, 2
        )

        self.focus_records.append(
            {
                "ProviderName": prov.upper(),
                "ServiceCategory": cat,
                "ResourceId": finding.resource,
                "ChargeCategory": "Adjustment",
                "ChargeDescription": f"{finding.rule_id}: {finding.title}",
                "EffectiveCostMonthlyUSD": f"{m:.2f}",
                "ListCostAnnualizedSavingsUSD": f"{a:.2f}",
                "EffortTier": eff,
                "PaybackDays": finding.payback_days,
                "Severity": finding.severity,
                "SourceFile": finding.file_path,
            }
        )

    def finalize(self) -> None:
        if self.total_annualized_savings_usd > 0.0 and self.focus_records:
            weighted_sum = sum(
                float(r["ListCostAnnualizedSavingsUSD"]) * float(r["PaybackDays"])
                for r in self.focus_records
            )
            self.weighted_avg_payback_days = round(
                weighted_sum / self.total_annualized_savings_usd, 1
            )
        elif self.focus_records:
            self.weighted_avg_payback_days = round(
                sum(float(r["PaybackDays"]) for r in self.focus_records) / len(self.focus_records),
                1,
            )

    def to_dict(self) -> dict[str, Any]:
        self.finalize()
        return asdict(self)

    def to_focus_csv(self) -> str:
        self.finalize()
        buf = io.StringIO()
        fieldnames = [
            "ProviderName",
            "ServiceCategory",
            "ResourceId",
            "ChargeCategory",
            "ChargeDescription",
            "EffectiveCostMonthlyUSD",
            "ListCostAnnualizedSavingsUSD",
            "EffortTier",
            "PaybackDays",
            "Severity",
            "SourceFile",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for row in self.focus_records:
            writer.writerow(row)
        return buf.getvalue()


def _make_finding(
    rule_id: str,
    provider: str,
    resource: str,
    file_path: str,
    line: int,
    message: str,
    monthly_waste_usd: float,
    metadata: dict[str, Any] | None = None,
) -> FinOpsFinding:
    spec = RULE_CATALOG[rule_id]
    effort_tier, payback_days = RULE_EFFORT_MAP[rule_id]
    monthly = round(max(0.0, float(monthly_waste_usd)), 2)
    annual = round(monthly * 12.0, 2)
    return FinOpsFinding(
        rule_id=rule_id,
        title=spec["title"],
        severity=spec["severity"],
        provider=provider.lower(),
        category=RULE_CATEGORIES[rule_id],
        resource=resource,
        file_path=file_path,
        line=line,
        message=message,
        monthly_waste_usd=monthly,
        annualized_savings_usd=annual,
        effort_tier=effort_tier,
        payback_days=payback_days,
        remediation=spec["remediation"],
        compliance=list(spec["compliance"]),
        metadata=metadata or {},
    )


def _rightsize_target_sku(sku: str) -> str:
    """Suggest deterministic smaller target SKU for over-provisioned compute."""
    size_chain = [
        ("24xlarge", "12xlarge"),
        ("16xlarge", "8xlarge"),
        ("12xlarge", "6xlarge"),
        ("8xlarge", "4xlarge"),
        ("4xlarge", "2xlarge"),
        ("2xlarge", "xlarge"),
        ("xlarge", "large"),
        ("large", "medium"),
        ("standard-32", "standard-16"),
        ("standard-16", "standard-8"),
        ("standard-8", "standard-4"),
        ("standard-4", "standard-2"),
        ("D32s", "D16s"),
        ("D16s", "D8s"),
        ("D8s", "D4s"),
        ("D4s", "D2s"),
    ]
    for src, dst in size_chain:
        if src in sku:
            return sku.replace(src, dst, 1)
    return f"{sku}-rightsized-50pct"


# ---------------------------------------------------------------------------
# JSON FinOps Inventory Auditor (FINOPS-001 .. FINOPS-015)
# ---------------------------------------------------------------------------


def audit_finops_json_data(data: dict[str, Any], file_path: str = "<memory>") -> list[FinOpsFinding]:
    """Audit normalized multi-cloud FinOps inventory JSON across all 15 rules."""
    findings: list[FinOpsFinding] = []
    if not isinstance(data, dict):
        return findings

    # FINOPS-001: Unattached / orphaned block storage volumes
    for vol in data.get("block_volumes", []):
        if not isinstance(vol, dict):
            continue
        state = str(vol.get("state", "")).lower()
        attached = vol.get("attached", state not in ("available", "unattached", "orphaned"))
        if not attached or state in ("available", "unattached", "orphaned"):
            provider = str(vol.get("provider", "aws")).lower()
            size_gb = float(vol.get("size_gb", 0))
            rate = float(vol.get("price_per_gb_month", 0.10))
            monthly = float(vol.get("monthly_cost_usd", size_gb * rate))
            findings.append(
                _make_finding(
                    "FINOPS-001",
                    provider,
                    str(vol.get("id", "unknown-volume")),
                    file_path,
                    1,
                    f"Unattached block volume ({size_gb:.0f} GB, type={vol.get('volume_type', 'unknown')}) "
                    f"incurring ${monthly:.2f}/mo.",
                    monthly,
                    {"size_gb": size_gb, "volume_type": vol.get("volume_type", "")},
                )
            )

    # FINOPS-002: Idle / over-provisioned compute instances or GPU nodes
    for inst in data.get("compute_instances", []):
        if not isinstance(inst, dict):
            continue
        cpu_p95 = float(inst.get("cpu_p95", 100.0))
        mem_p95 = float(inst.get("mem_p95", 100.0))
        gpu_p95 = inst.get("gpu_p95")
        is_idle_gpu = gpu_p95 is not None and float(gpu_p95) < 15.0
        if (cpu_p95 < 15.0 and mem_p95 < 25.0) or is_idle_gpu:
            provider = str(inst.get("provider", "aws")).lower()
            monthly_cost = float(inst.get("monthly_cost_usd", 0.0))
            savings_ratio = 0.65 if is_idle_gpu else 0.50
            waste = monthly_cost * savings_ratio
            sku = str(inst.get("instance_type", "unknown"))
            target_sku = _rightsize_target_sku(sku)
            findings.append(
                _make_finding(
                    "FINOPS-002",
                    provider,
                    str(inst.get("id", "unknown-instance")),
                    file_path,
                    1,
                    f"Over-provisioned compute {sku} (cpu_p95={cpu_p95:.1f}%, mem_p95={mem_p95:.1f}%) -> "
                    f"rightsize to {target_sku} saving ${waste:.2f}/mo.",
                    waste,
                    {"current_sku": sku, "target_sku": target_sku, "cpu_p95": cpu_p95, "mem_p95": mem_p95},
                )
            )

    # FINOPS-003: Missing RI / Savings Plans / CUD / Azure Reservations (< 65% steady-state)
    for cov in data.get("commitment_coverage", []):
        if not isinstance(cov, dict):
            continue
        pct = float(cov.get("coverage_pct", 100.0))
        if pct < 65.0:
            provider = str(cov.get("provider", "aws")).lower()
            steady_monthly = float(cov.get("steady_state_monthly_spend_usd", 0.0))
            gap_ratio = max(0.0, (65.0 - pct) / 100.0)
            discount_1yr = float(cov.get("discount_1yr_pct", 30.0)) / 100.0
            discount_3yr = float(cov.get("discount_3yr_pct", 52.0)) / 100.0
            monthly_1yr = steady_monthly * gap_ratio * discount_1yr
            monthly_3yr = steady_monthly * gap_ratio * discount_3yr
            findings.append(
                _make_finding(
                    "FINOPS-003",
                    provider,
                    str(cov.get("account_or_scope", f"{provider}-compute-commitment")),
                    file_path,
                    1,
                    f"Commitment coverage is {pct:.1f}% (< 65% steady-state target) on "
                    f"${steady_monthly:,.2f}/mo baseline; 1yr CUD/SP saves ${monthly_1yr:,.2f}/mo "
                    f"(3yr saves ${monthly_3yr:,.2f}/mo).",
                    monthly_1yr,
                    {
                        "coverage_pct": pct,
                        "monthly_savings_1yr_usd": round(monthly_1yr, 2),
                        "monthly_savings_3yr_usd": round(monthly_3yr, 2),
                    },
                )
            )

    # FINOPS-004: Excessive NAT Gateway / cross-AZ / cross-region egress without private endpoints
    for net in data.get("network_egress", []):
        if not isinstance(net, dict):
            continue
        nat_gb = float(net.get("nat_processed_gb_monthly", 0.0))
        cross_az_gb = float(net.get("cross_az_gb_monthly", 0.0))
        has_private_ep = bool(net.get("has_private_endpoints", False))
        monthly_egress_cost = float(net.get("monthly_egress_cost_usd", nat_gb * 0.045 + cross_az_gb * 0.02))
        if (not has_private_ep) and (monthly_egress_cost >= 250.0 or nat_gb >= 5000.0 or cross_az_gb >= 10000.0):
            provider = str(net.get("provider", "aws")).lower()
            savings = monthly_egress_cost * 0.70
            findings.append(
                _make_finding(
                    "FINOPS-004",
                    provider,
                    str(net.get("vpc_id", "vpc-egress")),
                    file_path,
                    1,
                    f"NAT/cross-AZ egress (${monthly_egress_cost:,.2f}/mo, NAT={nat_gb:.0f} GB, "
                    f"cross-AZ={cross_az_gb:.0f} GB) lacks VPC Gateway Endpoints / Private Service Connect / Private Link.",
                    savings,
                    {"nat_gb": nat_gb, "cross_az_gb": cross_az_gb},
                )
            )

    # FINOPS-005: BigQuery On-Demand ($6.25/TiB) runaway full-table scans
    for bq in data.get("bigquery_workloads", []):
        if not isinstance(bq, dict):
            continue
        pricing_model = str(bq.get("pricing_model", "on_demand")).lower()
        tib_monthly = float(bq.get("monthly_tib_scanned", 0.0))
        max_bytes = bq.get("maximum_bytes_billed")
        req_part = bool(bq.get("require_partition_filter", False))
        has_slots = pricing_model in ("editions", "autoscaling_slots", "flat_rate", "reservations")
        if (not has_slots) and (not req_part or max_bytes is None) and tib_monthly >= 25.0:
            on_demand_cost = tib_monthly * 6.25
            # Typical 45% savings from partition pruning + Editions autoscaling slots
            savings = on_demand_cost * 0.45
            findings.append(
                _make_finding(
                    "FINOPS-005",
                    "gcp",
                    str(bq.get("project_or_dataset", "bq-project")),
                    file_path,
                    1,
                    f"BigQuery On-Demand ({tib_monthly:.1f} TiB/mo @ $6.25/TiB = ${on_demand_cost:,.2f}/mo) "
                    f"lacks require_partition_filter or maximum_bytes_billed / Autoscaling Slots.",
                    savings,
                    {"monthly_tib_scanned": tib_monthly, "on_demand_cost_usd": round(on_demand_cost, 2)},
                )
            )

    # FINOPS-006: Missing object storage lifecycle tiering & incomplete multipart abort
    for bkt in data.get("object_buckets", []):
        if not isinstance(bkt, dict):
            continue
        has_lifecycle = bool(bkt.get("has_lifecycle_tiering", False))
        has_abort_mpu = bool(bkt.get("has_abort_multipart_rule", False))
        if not has_lifecycle or not has_abort_mpu:
            provider = str(bkt.get("provider", "aws")).lower()
            size_tb = float(bkt.get("size_tb", 0.0))
            monthly_cost = float(bkt.get("monthly_cost_usd", size_tb * 23.0))
            savings = monthly_cost * (0.35 if not has_lifecycle else 0.12)
            missing = []
            if not has_lifecycle:
                missing.append("lifecycle tiering/Autoclass")
            if not has_abort_mpu:
                missing.append("abort-incomplete-multipart rule")
            findings.append(
                _make_finding(
                    "FINOPS-006",
                    provider,
                    str(bkt.get("name", "unnamed-bucket")),
                    file_path,
                    1,
                    f"Object bucket ({size_tb:.1f} TB) missing {' and '.join(missing)}.",
                    savings,
                    {"size_tb": size_tb, "missing": missing},
                )
            )

    # FINOPS-007: Zombie snapshots, aged AMIs, unreferenced container image digests (> 90 days)
    for snap in data.get("aged_snapshots_and_images", []):
        if not isinstance(snap, dict):
            continue
        age_days = int(snap.get("age_days", 0))
        referenced = bool(snap.get("referenced", False))
        if age_days > 90 and not referenced:
            provider = str(snap.get("provider", "aws")).lower()
            monthly = float(snap.get("monthly_cost_usd", float(snap.get("size_gb", 0)) * 0.05))
            findings.append(
                _make_finding(
                    "FINOPS-007",
                    provider,
                    str(snap.get("id", "aged-artifact")),
                    file_path,
                    1,
                    f"Unreferenced {snap.get('artifact_type', 'snapshot')} aged {age_days} days (> 90d) "
                    f"costing ${monthly:.2f}/mo.",
                    monthly,
                    {"age_days": age_days, "artifact_type": snap.get("artifact_type", "snapshot")},
                )
            )

    # FINOPS-008: Unlabeled / untagged resources missing mandatory FOCUS 1.0 allocation tags
    for res in data.get("tagged_resources", []):
        if not isinstance(res, dict):
            continue
        tags = res.get("tags") or res.get("labels") or {}
        if not isinstance(tags, dict):
            tags = {}
        lower_keys = {str(k).lower(): str(v).strip() for k, v in tags.items() if str(v).strip()}
        missing_tags = [t for t in REQUIRED_FINOPS_TAGS if t not in lower_keys]
        if missing_tags:
            provider = str(res.get("provider", "aws")).lower()
            monthly_spend = float(res.get("monthly_cost_usd", 0.0))
            # Unallocated spend historically conceals ~15% shadow waste
            waste_estimate = round(monthly_spend * 0.15, 2)
            findings.append(
                _make_finding(
                    "FINOPS-008",
                    provider,
                    str(res.get("id", "untagged-resource")),
                    file_path,
                    1,
                    f"Resource missing mandatory FOCUS 1.0 tags {missing_tags}; breaks showback/chargeback "
                    f"on ${monthly_spend:,.2f}/mo spend.",
                    waste_estimate,
                    {"missing_tags": missing_tags, "unallocated_spend_usd": monthly_spend},
                )
            )

    # FINOPS-009: Kubernetes / AKS / GKE over-requesting & missing Autoscaler/Spot
    for k8s in data.get("k8s_workloads", []):
        if not isinstance(k8s, dict):
            continue
        req_cpu = float(k8s.get("cpu_request_cores", 0.0))
        p95_cpu = float(k8s.get("cpu_p95_cores", req_cpu))
        req_mem = float(k8s.get("mem_request_gi", 0.0))
        p95_mem = float(k8s.get("mem_p95_gi", req_mem))
        autoscaler = bool(k8s.get("autoscaler_enabled", True))
        spot_enabled = bool(k8s.get("spot_enabled", True))
        stateless = bool(k8s.get("stateless", False))

        cpu_over = req_cpu > 0 and (p95_cpu / req_cpu) < 0.35
        mem_over = req_mem > 0 and (p95_mem / req_mem) < 0.40
        missing_elasticity = (not autoscaler) or (stateless and not spot_enabled)
        if cpu_over or mem_over or missing_elasticity:
            monthly_cost = float(k8s.get("monthly_cost_usd", 0.0))
            ratio = 0.55 if (stateless and not spot_enabled) else 0.40
            waste = monthly_cost * ratio
            findings.append(
                _make_finding(
                    "FINOPS-009",
                    str(k8s.get("provider", "k8s")).lower(),
                    str(k8s.get("workload", "k8s-deployment")),
                    file_path,
                    1,
                    f"K8s workload over-requested (CPU {p95_cpu:.2f}/{req_cpu:.2f} cores, "
                    f"Mem {p95_mem:.1f}/{req_mem:.1f} Gi) or missing Autoscaler/Spot pool.",
                    waste,
                    {"cpu_over": cpu_over, "mem_over": mem_over, "autoscaler": autoscaler, "spot": spot_enabled},
                )
            )

    # FINOPS-010: Non-production DBs & clusters running 24x7 without off-hours scheduling
    for nonprod in data.get("nonprod_schedules", []):
        if not isinstance(nonprod, dict):
            continue
        env = str(nonprod.get("env", "")).lower()
        scheduled = bool(nonprod.get("off_hours_schedule_enabled", False))
        hours_per_week = float(nonprod.get("running_hours_per_week", 168.0))
        if env in ("dev", "staging", "qa", "sandbox", "test") and (not scheduled or hours_per_week > 80.0):
            provider = str(nonprod.get("provider", "aws")).lower()
            monthly_cost = float(nonprod.get("monthly_cost_usd", 0.0))
            # 128 idle hours / 168 total hours = 76.19%
            waste = monthly_cost * (128.0 / 168.0)
            findings.append(
                _make_finding(
                    "FINOPS-010",
                    provider,
                    str(nonprod.get("id", "nonprod-db")),
                    file_path,
                    1,
                    f"Non-prod resource ({env}) runs {hours_per_week:.0f}h/week without off-hours scheduling "
                    f"(128 idle hrs/wk = ${waste:,.2f}/mo waste).",
                    waste,
                    {"env": env, "running_hours_per_week": hours_per_week},
                )
            )

    # FINOPS-011: Uncapped observability ingestion & infinite retention
    for obs in data.get("observability_sinks", []):
        if not isinstance(obs, dict):
            continue
        retention_days = obs.get("retention_days")
        has_exclusion = bool(obs.get("has_exclusion_filters", False))
        cold_archive = bool(obs.get("cold_archive_routing", False))
        is_infinite = retention_days is None or int(retention_days) == 0 or int(retention_days) > 365
        if is_infinite or (not has_exclusion and not cold_archive):
            provider = str(obs.get("provider", "aws")).lower()
            monthly_cost = float(obs.get("monthly_cost_usd", 0.0))
            waste = monthly_cost * 0.45
            findings.append(
                _make_finding(
                    "FINOPS-011",
                    provider,
                    str(obs.get("name", "log-group")),
                    file_path,
                    1,
                    f"Observability sink has retention={retention_days} days, exclusion_filters={has_exclusion}, "
                    f"cold_archive={cold_archive}; uncapped ingestion wastes ${waste:,.2f}/mo.",
                    waste,
                    {"retention_days": retention_days, "has_exclusion": has_exclusion},
                )
            )

    # FINOPS-012: Legacy generation instances & storage (gp2, m5, c5, Standard_D_v3)
    legacy_patterns = re.compile(
        r"^(gp2|io1|m4\.|m5\.|c4\.|c5\.|r4\.|r5\.|n1-|standard_d\d+s?_v[23]|standard_e\d+s?_v[23])",
        re.IGNORECASE,
    )
    for leg in data.get("generation_inventory", []):
        if not isinstance(leg, dict):
            continue
        sku = str(leg.get("sku_or_type", ""))
        if legacy_patterns.search(sku):
            provider = str(leg.get("provider", "aws")).lower()
            monthly_cost = float(leg.get("monthly_cost_usd", 0.0))
            waste = monthly_cost * 0.20
            findings.append(
                _make_finding(
                    "FINOPS-012",
                    provider,
                    str(leg.get("id", sku)),
                    file_path,
                    1,
                    f"Legacy generation SKU '{sku}' incurs ~20% price/perf penalty vs gp3 / Graviton m7g / Dv5.",
                    waste,
                    {"legacy_sku": sku},
                )
            )

    # FINOPS-013: Idle load balancers & unassociated static Elastic/Public IPs
    for lb in data.get("network_assets", []):
        if not isinstance(lb, dict):
            continue
        kind = str(lb.get("kind", "")).lower()
        idle = False
        if kind in ("alb", "nlb", "clb", "load_balancer"):
            healthy = int(lb.get("healthy_targets", 0))
            req_count = int(lb.get("requests_14d", 0))
            idle = healthy == 0 or req_count == 0
        elif kind in ("eip", "elastic_ip", "static_ip", "public_ip"):
            idle = not bool(lb.get("associated", False))
        if idle:
            provider = str(lb.get("provider", "aws")).lower()
            default_cost = 22.50 if "ip" not in kind else 3.65
            monthly = float(lb.get("monthly_cost_usd", default_cost))
            findings.append(
                _make_finding(
                    "FINOPS-013",
                    provider,
                    str(lb.get("id", "idle-network-asset")),
                    file_path,
                    1,
                    f"Idle/unassociated {kind} incurs ${monthly:.2f}/mo unnecessary fixed hourly cost.",
                    monthly,
                    {"kind": kind},
                )
            )

    # FINOPS-014: Missing anomaly detection budgets & programmatic budget alerts
    budgets = data.get("budgets_and_anomalies")
    if isinstance(budgets, list):
        for b in budgets:
            if not isinstance(b, dict):
                continue
            has_budget = bool(b.get("budget_configured", False))
            has_anomaly = bool(b.get("anomaly_detection_enabled", False))
            has_forecast_alert = bool(b.get("forecast_alert_100pct", False))
            if not (has_budget and has_anomaly and has_forecast_alert):
                provider = str(b.get("provider", "aws")).lower()
                monthly_spend = float(b.get("account_monthly_spend_usd", 0.0))
                # Missing anomaly controls typically expose 5% monthly runaway risk
                waste_risk = monthly_spend * 0.05
                findings.append(
                    _make_finding(
                        "FINOPS-014",
                        provider,
                        str(b.get("account_id", "cloud-account")),
                        file_path,
                        1,
                        f"Missing automated FinOps guardrails (budget={has_budget}, anomaly={has_anomaly}, "
                        f"forecast_100pct={has_forecast_alert}).",
                        waste_risk,
                        {"budget": has_budget, "anomaly": has_anomaly, "forecast_alert": has_forecast_alert},
                    )
                )

    # FINOPS-015: Multi-cloud egress arbitrage & idle AI/LLM GPU inference capacity waste
    for ai in data.get("ai_and_multicloud_egress", []):
        if not isinstance(ai, dict):
            continue
        gpu_util = float(ai.get("gpu_duty_cycle_pct", 100.0))
        prompt_cache = bool(ai.get("prompt_caching_enabled", True))
        cross_cloud_tb = float(ai.get("cross_cloud_egress_tb_monthly", 0.0))
        token_quota = bool(ai.get("token_quota_enforced", True))
        if gpu_util < 30.0 or cross_cloud_tb >= 10.0 or not prompt_cache or not token_quota:
            provider = str(ai.get("provider", "gcp")).lower()
            monthly_cost = float(ai.get("monthly_cost_usd", cross_cloud_tb * 90.0))
            waste = monthly_cost * 0.45
            findings.append(
                _make_finding(
                    "FINOPS-015",
                    provider,
                    str(ai.get("workload_id", "ai-gpu-egress")),
                    file_path,
                    1,
                    f"AI/LLM or multi-cloud egress inefficiency (gpu_duty={gpu_util:.1f}%, "
                    f"cross_cloud_egress={cross_cloud_tb:.1f} TB/mo, prompt_cache={prompt_cache}, "
                    f"token_quota={token_quota}) wasting ${waste:,.2f}/mo.",
                    waste,
                    {"gpu_duty_cycle_pct": gpu_util, "cross_cloud_egress_tb": cross_cloud_tb},
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Terraform HCL Static FinOps Auditor (.tf)
# ---------------------------------------------------------------------------


def audit_finops_terraform(text: str, file_path: str = "<memory.tf>") -> list[FinOpsFinding]:
    """Static Terraform HCL FinOps analyzer for common waste patterns."""
    findings: list[FinOpsFinding] = []

    # Detect AWS EBS gp2 (FINOPS-012)
    for m in re.finditer(r'resource\s+"(aws_ebs_volume|aws_instance)"\s+"([^"]+)"\s*\{', text):
        res_type, res_name = m.group(1), m.group(2)
        line = text.count("\n", 0, m.start()) + 1
        snippet = text[m.start() : m.start() + 1200]
        if re.search(r'(?:volume_type|type)\s*=\s*"gp2"', snippet):
            findings.append(
                _make_finding(
                    "FINOPS-012",
                    "aws",
                    f"{res_type}.{res_name}",
                    file_path,
                    line,
                    "Legacy EBS volume type 'gp2' detected in Terraform; migrate to 'gp3' for ~20% savings.",
                    40.0,
                )
            )
        if re.search(r'instance_type\s*=\s*"(m4|m5|c4|c5|r4|r5)\.', snippet):
            findings.append(
                _make_finding(
                    "FINOPS-012",
                    "aws",
                    f"{res_type}.{res_name}",
                    file_path,
                    line,
                    "Legacy EC2 instance family detected in Terraform; modernize to Graviton m7g/c7g or 7th-gen.",
                    120.0,
                )
            )
        # Missing mandatory tags (FINOPS-008)
        tags_match = re.search(r"tags\s*=\s*\{([^}]*)\}", snippet, re.DOTALL)
        if tags_match:
            tag_block = tags_match.group(1).lower()
            missing = [t for t in REQUIRED_FINOPS_TAGS if t not in tag_block]
            if missing:
                findings.append(
                    _make_finding(
                        "FINOPS-008",
                        "aws",
                        f"{res_type}.{res_name}",
                        file_path,
                        line,
                        f"Terraform resource missing mandatory FinOps tags: {missing}.",
                        50.0,
                    )
                )
        else:
            findings.append(
                _make_finding(
                    "FINOPS-008",
                    "aws",
                    f"{res_type}.{res_name}",
                    file_path,
                    line,
                    "Terraform resource omits mandatory FinOps tags block (cost_center, owner, env, service).",
                    50.0,
                )
            )

    # Detect CloudWatch Log Group with missing/infinite retention (FINOPS-011)
    for m in re.finditer(r'resource\s+"aws_cloudwatch_log_group"\s+"([^"]+)"\s*\{', text):
        res_name = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        snippet = text[m.start() : m.start() + 600]
        if "retention_in_days" not in snippet:
            findings.append(
                _make_finding(
                    "FINOPS-011",
                    "aws",
                    f"aws_cloudwatch_log_group.{res_name}",
                    file_path,
                    line,
                    "CloudWatch Log Group omits retention_in_days (defaults to infinite retention).",
                    150.0,
                )
            )

    # Detect BigQuery table missing require_partition_filter (FINOPS-005)
    for m in re.finditer(r'resource\s+"google_bigquery_table"\s+"([^"]+)"\s*\{', text):
        res_name = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        snippet = text[m.start() : m.start() + 900]
        if "require_partition_filter" not in snippet or re.search(
            r"require_partition_filter\s*=\s*false", snippet
        ):
            findings.append(
                _make_finding(
                    "FINOPS-005",
                    "gcp",
                    f"google_bigquery_table.{res_name}",
                    file_path,
                    line,
                    "BigQuery table lacks require_partition_filter = true, enabling runaway $6.25/TiB full scans.",
                    450.0,
                )
            )

    # Detect S3/GCS bucket without lifecycle block (FINOPS-006)
    for m in re.finditer(r'resource\s+"google_storage_bucket"\s+"([^"]+)"\s*\{', text):
        res_name = m.group(1)
        line = text.count("\n", 0, m.start()) + 1
        snippet = text[m.start() : m.start() + 1000]
        if "lifecycle_rule" not in snippet and "autoclass" not in snippet:
            findings.append(
                _make_finding(
                    "FINOPS-006",
                    "gcp",
                    f"google_storage_bucket.{res_name}",
                    file_path,
                    line,
                    "GCS bucket lacks autoclass or lifecycle_rule tiering/abort-multipart policy.",
                    180.0,
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Kubernetes YAML FinOps Static Auditor (.yaml / .yml)
# ---------------------------------------------------------------------------


def audit_finops_k8s_yaml(text: str, file_path: str = "<memory.yaml>") -> list[FinOpsFinding]:
    """Audit Kubernetes Deployment/StatefulSet YAML for FinOps sizing & tag hygiene."""
    findings: list[FinOpsFinding] = []
    docs = re.split(r"(?m)^---\s*$", text)
    for doc in docs:
        if not doc.strip():
            continue
        kind_m = re.search(r"(?m)^\s*kind:\s*(Deployment|StatefulSet|DaemonSet)\s*$", doc)
        if not kind_m:
            continue
        name_m = re.search(r"(?m)^\s*name:\s*([A-Za-z0-9_.-]+)\s*$", doc)
        res_name = name_m.group(1) if name_m else "k8s-workload"
        # Check massive CPU request without HPA/autoscaling annotation or missing requests
        cpu_req_m = re.search(r"requests:.*?cpu:\s*[\"']?(\d+)(m)?[\"']?", doc, re.DOTALL)
        if cpu_req_m:
            val = int(cpu_req_m.group(1))
            cores = val / 1000.0 if cpu_req_m.group(2) == "m" else float(val)
            if cores >= 8.0 and "karpenter" not in doc.lower() and "spot" not in doc.lower():
                findings.append(
                    _make_finding(
                        "FINOPS-009",
                        "k8s",
                        res_name,
                        file_path,
                        1,
                        f"K8s {kind_m.group(1)} '{res_name}' requests {cores:.1f} CPU cores without Spot/Karpenter scheduling.",
                        round(cores * 28.0, 2),
                    )
                )
        # Missing FinOps labels
        lower_doc = doc.lower()
        missing = [t for t in REQUIRED_FINOPS_TAGS if f"{t}:" not in lower_doc]
        if missing:
            findings.append(
                _make_finding(
                    "FINOPS-008",
                    "k8s",
                    res_name,
                    file_path,
                    1,
                    f"K8s {kind_m.group(1)} '{res_name}' missing mandatory FOCUS 1.0 labels: {missing}.",
                    65.0,
                )
            )
    return findings


def build_savings_ledger(findings: list[FinOpsFinding]) -> FinOpsSavingsLedger:
    ledger = FinOpsSavingsLedger()
    for f in findings:
        ledger.add_finding(f)
    ledger.finalize()
    return ledger


def audit_path(target: Path) -> tuple[list[FinOpsFinding], FinOpsSavingsLedger]:
    findings: list[FinOpsFinding] = []
    files = [target] if target.is_file() else sorted(target.rglob("*"))
    for fp in files:
        if not fp.is_file():
            continue
        suffix = fp.suffix.lower()
        if suffix == ".json":
            try:
                data = json.loads(fp.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            if isinstance(data, dict) and any(
                k in data
                for k in (
                    "block_volumes",
                    "compute_instances",
                    "commitment_coverage",
                    "network_egress",
                    "bigquery_workloads",
                    "object_buckets",
                    "aged_snapshots_and_images",
                    "tagged_resources",
                    "k8s_workloads",
                    "nonprod_schedules",
                    "observability_sinks",
                    "generation_inventory",
                    "network_assets",
                    "budgets_and_anomalies",
                    "ai_and_multicloud_egress",
                )
            ):
                findings.extend(audit_finops_json_data(data, str(fp)))
        elif suffix == ".tf":
            try:
                text = fp.read_text(encoding="utf-8")
            except OSError:
                continue
            findings.extend(audit_finops_terraform(text, str(fp)))
        elif suffix in (".yaml", ".yml"):
            try:
                text = fp.read_text(encoding="utf-8")
            except OSError:
                continue
            findings.extend(audit_finops_k8s_yaml(text, str(fp)))

    ledger = build_savings_ledger(findings)
    return findings, ledger


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-Cloud FinOps Cost Governance Auditor (FINOPS-001..015)")
    parser.add_argument("--target", required=True, help="Target file or directory to audit")
    parser.add_argument("--json", dest="json_out", help="Optional JSON report output path")
    parser.add_argument("--focus-csv", dest="focus_csv", help="Optional FOCUS 1.0 normalized CSV output path")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"ERROR: target path does not exist: {target}", file=sys.stderr)
        return 2

    findings, ledger = audit_path(target)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "finding_count": len(findings),
        "savings_ledger": ledger.to_dict(),
        "findings": [f.to_dict() for f in findings],
    }

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    if args.focus_csv:
        Path(args.focus_csv).write_text(ledger.to_focus_csv(), encoding="utf-8")

    print(
        f"[{TOOL_NAME}] Findings={len(findings)} | "
        f"MonthlyWaste=${ledger.total_monthly_waste_usd:,.2f} | "
        f"AnnualizedSavings=${ledger.total_annualized_savings_usd:,.2f}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
