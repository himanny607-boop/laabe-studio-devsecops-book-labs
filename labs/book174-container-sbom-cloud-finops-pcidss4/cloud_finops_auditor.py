#!/usr/bin/env python3
"""
Book174 Pillar 2 Auditor — Multi-Cloud FinOps Engineering, FOCUS 1.0 & Waste Elimination.
Companion Tool: LS-95 (CloudFinOpsWasteGuard Pro) / tool_190.
Rules: FINOPS-001 through FINOPS-020 (20 deterministic zero-dependency FinOps rules).
Python 3.11+ standard library only. Never emits bytecode when run with python3 -B.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

TOOL_ID = "tool_190"
SKU_ID = "LS-95"
PRODUCT_NAME = "CloudFinOpsWasteGuard Pro"
PILLAR = "Multi-Cloud FinOps & FOCUS 1.0 Governance"
VERSION = "1.0.0"

RULE_METADATA: dict[str, dict[str, str]] = {
    "FINOPS-001": {
        "title": "Missing Mandatory FinOps Cost Allocation Tags (cost_center, owner, environment, service)",
        "severity": "HIGH",
        "cwe": "CWE-710",
        "remediation": "Enforce mandatory FinOps allocation tags (cost_center, owner, environment, service) via IaC policies and cloud tag policies.",
    },
    "FINOPS-002": {
        "title": "Non-Compliant FinOps FOCUS 1.0 Billing Export Schema",
        "severity": "HIGH",
        "cwe": "CWE-710",
        "remediation": "Include mandatory FOCUS 1.0 columns (BillingAccountId, BilledCost, EffectiveCost, ChargeCategory, ResourceId, PricingCategory).",
    },
    "FINOPS-003": {
        "title": "Idle or Severely Underutilized GPU Compute Instance (Utilization < 15%)",
        "severity": "CRITICAL",
        "cwe": "CWE-400",
        "remediation": "Implement MIG/time-slicing, autoscale GPU node pools to zero, or terminate idle A100/H100/L4 instances immediately.",
    },
    "FINOPS-004": {
        "title": "Zombie / Idle General-Purpose Compute Instance (CPU < 5% & Network < 5 MB/day)",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "remediation": "Snapshot and terminate zombie EC2/GCE/Azure VMs or right-size down to burstable/smaller families.",
    },
    "FINOPS-005": {
        "title": "Orphaned / Unattached Block Storage Volume Incurring Ongoing Spend",
        "severity": "HIGH",
        "cwe": "CWE-404",
        "remediation": "Archive to cold snapshot if required for compliance and delete unattached EBS, Persistent Disk, or Managed Disk volumes.",
    },
    "FINOPS-006": {
        "title": "Unassociated Elastic IP or Static Public IPv4 Address",
        "severity": "MEDIUM",
        "cwe": "CWE-404",
        "remediation": "Release unassociated public IPv4 addresses to eliminate hourly idle IP charges and reduce attack surface.",
    },
    "FINOPS-007": {
        "title": "Idle NAT Gateway or Missing Private VPC Gateway Endpoint for Object Storage",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "remediation": "Delete zero-traffic NAT Gateways and route S3/DynamoDB/GCS traffic through zero-cost Gateway VPC Endpoints / Private Google Access.",
    },
    "FINOPS-008": {
        "title": "Kubernetes Pod Over-Provisioned CPU/Memory Requests (> 3x P95) or Missing Requests/Limits",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "remediation": "Set explicit resources.requests and limits aligned to P95 usage using Vertical Pod Autoscaler (VPA) recommendations.",
    },
    "FINOPS-009": {
        "title": "Missing Kubernetes Autoscaling (HPA / VPA / Karpenter Consolidation)",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "remediation": "Enable HPA/KEDA for workload scaling and Karpenter consolidation (WhenEmptyOrUnderutilized) for node right-sizing.",
    },
    "FINOPS-010": {
        "title": "Legacy Generation Compute Instance or Block Storage Volume (gp2 / m4 / c4 / t2)",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "remediation": "Migrate gp2 volumes to gp3 (~20% lower $/GB) and modernize legacy compute to current-gen or ARM64 Graviton/Tau families.",
    },
    "FINOPS-011": {
        "title": "Object Storage Bucket Missing Lifecycle Tiering or Expiration Policy",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "remediation": "Configure S3 Intelligent-Tiering / Glacier transitions, GCS Autoclass, or Azure Blob lifecycle policies to expire stale objects.",
    },
    "FINOPS-012": {
        "title": "Stale Storage Snapshots or Unreferenced Machine Images Retained > 90 Days",
        "severity": "MEDIUM",
        "cwe": "CWE-404",
        "remediation": "Automate snapshot lifecycle retention policies (AWS DLM / GCP Snapshot Schedules) to prune orphaned snapshots older than 90 days.",
    },
    "FINOPS-013": {
        "title": "Unbounded Cross-AZ or Internet Egress Data Transfer Anti-Pattern",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "remediation": "Enable Kubernetes Topology-Aware Routing, co-locate chatty replicas in-AZ, and route egress through CDN/PrivateLink.",
    },
    "FINOPS-014": {
        "title": "Unbounded Cloud Log Retention (Infinite / 0 Days) or Verbose Debug Logging in Production",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "remediation": "Cap hot log retention (30–90 days), archive compliance logs to cold object storage, and disable DEBUG verbosity in production.",
    },
    "FINOPS-015": {
        "title": "Non-Production Compute or Database Environment Running 24x7 Without Off-Hours Schedule",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "remediation": "Apply automated start/stop schedules to dev/qa/staging clusters and databases to save 65%+ on non-production run hours.",
    },
    "FINOPS-016": {
        "title": "Low Committed Use / Savings Plan Coverage (< 60%) or Underutilized Commitments (< 80%)",
        "severity": "HIGH",
        "cwe": "CWE-710",
        "remediation": "Right-size baseline compute before layering 1-year/3-year Savings Plans or CUDs to maintain >= 60% coverage and >= 80% utilization.",
    },
    "FINOPS-017": {
        "title": "Over-Provisioned Managed Database or Unnecessary Multi-AZ Standby in Non-Prod",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "remediation": "Downsize low-CPU RDS/CloudSQL instances, disable Multi-AZ in dev/test, and eliminate unused provisioned IOPS.",
    },
    "FINOPS-018": {
        "title": "Missing Cloud Budget Threshold Alerts or Cost Anomaly Detection Monitors",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "remediation": "Configure AWS Budgets / Cost Anomaly Detection, GCP Billing Budgets, or Azure Cost Alerts with automated Slack/PagerDuty routing.",
    },
    "FINOPS-019": {
        "title": "Abandoned Load Balancer with Zero Healthy Targets or Zero Requests",
        "severity": "MEDIUM",
        "cwe": "CWE-404",
        "remediation": "Consolidate Ingress controllers and decommission idle ALB/NLB/CLB resources serving zero active targets.",
    },
    "FINOPS-020": {
        "title": "Fault-Tolerant Batch or Stateless Workloads Running 100% On-Demand Without Spot/Preemptible",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "remediation": "Use Spot / Preemptible / Low-Priority capacity pools with multi-instance-type diversification for stateless and batch workloads.",
    },
}

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
REQUIRED_TAGS = {"cost_center", "owner", "environment", "service"}
REQUIRED_FOCUS_FIELDS = {
    "BillingAccountId",
    "BilledCost",
    "EffectiveCost",
    "ChargeCategory",
    "ResourceId",
    "PricingCategory",
}
LEGACY_INSTANCE_PREFIXES = ("m4.", "c4.", "r4.", "t2.", "n1-standard", "Standard_D1_v2", "Standard_A")
NONPROD_ENVS = {"dev", "development", "qa", "test", "staging", "sandbox"}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    pillar: str
    tool_id: str
    sku_id: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    cwe: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _make_finding(rule_id: str, file_path: str, line: int, message: str, evidence: str = "") -> Finding:
    meta = RULE_METADATA[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR,
        tool_id=TOOL_ID,
        sku_id=SKU_ID,
        severity=meta["severity"],
        title=meta["title"],
        message=message,
        file_path=file_path,
        line=max(1, line),
        cwe=meta["cwe"],
        remediation=meta["remediation"],
        evidence=evidence[:180],
    )


def _find_line(text: str, needle: str) -> int:
    if not needle:
        return 1
    idx = text.find(needle)
    return 1 if idx < 0 else text.count("\n", 0, idx) + 1


def _audit_finops_json(data: dict[str, Any], raw: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []

    # FINOPS-001: Tag compliance
    resources = data.get("resources", []) if isinstance(data.get("resources"), list) else []
    if "tags" in data and isinstance(data["tags"], dict):
        missing = sorted(REQUIRED_TAGS - {k.lower() for k in data["tags"].keys() if str(data["tags"][k]).strip()})
        if missing:
            findings.append(
                _make_finding(
                    "FINOPS-001",
                    file_path,
                    _find_line(raw, "tags"),
                    f"Resource missing mandatory FinOps allocation tags: {', '.join(missing)}.",
                    ",".join(missing),
                )
            )
    for res in resources:
        if not isinstance(res, dict):
            continue
        rid = str(res.get("id", res.get("name", "resource")))
        tags = res.get("tags", {})
        if isinstance(tags, dict):
            missing = sorted(REQUIRED_TAGS - {k.lower() for k in tags.keys() if str(tags[k]).strip()})
            if missing:
                findings.append(
                    _make_finding(
                        "FINOPS-001",
                        file_path,
                        _find_line(raw, rid),
                        f"Resource '{rid}' missing mandatory FinOps tags: {', '.join(missing)}.",
                        f"{rid}:missing={','.join(missing)}",
                    )
                )

    # FINOPS-002: FOCUS 1.0 schema check
    focus_records = data.get("focusRecords") or data.get("focus_records")
    if isinstance(focus_records, list):
        for rec in focus_records:
            if not isinstance(rec, dict):
                continue
            missing_cols = sorted(REQUIRED_FOCUS_FIELDS - set(rec.keys()))
            if missing_cols:
                findings.append(
                    _make_finding(
                        "FINOPS-002",
                        file_path,
                        _find_line(raw, "focus"),
                        f"FOCUS 1.0 billing record missing mandatory columns: {', '.join(missing_cols)}.",
                        ",".join(missing_cols),
                    )
                )
                break
    elif "focusSchemaColumns" in data and isinstance(data["focusSchemaColumns"], list):
        present = set(str(c) for c in data["focusSchemaColumns"])
        missing_cols = sorted(REQUIRED_FOCUS_FIELDS - present)
        if missing_cols:
            findings.append(
                _make_finding(
                    "FINOPS-002",
                    file_path,
                    _find_line(raw, "focusSchemaColumns"),
                    f"FOCUS 1.0 billing export schema missing required fields: {', '.join(missing_cols)}.",
                    ",".join(missing_cols),
                )
            )

    # FINOPS-003, FINOPS-004, FINOPS-010, FINOPS-015, FINOPS-020: Compute / GPU instances
    instances = data.get("instances", []) if isinstance(data.get("instances"), list) else []
    for inst in instances:
        if not isinstance(inst, dict):
            continue
        iid = str(inst.get("id", "instance"))
        itype = str(inst.get("instanceType", ""))
        gpu_count = int(inst.get("gpuCount", 0) or 0)
        gpu_util = inst.get("gpuUtilizationPct")
        cpu_util = inst.get("cpuUtilizationPct")
        net_mb = inst.get("networkMBPerDay")
        idle_days = int(inst.get("idleDays", 0) or 0)
        env = str(inst.get("environment", "")).lower()
        schedule = inst.get("offHoursSchedule")
        workload_class = str(inst.get("workloadClass", "")).lower()
        pricing = str(inst.get("pricingModel", "")).lower()

        if gpu_count > 0 and gpu_util is not None and float(gpu_util) < 15.0:
            findings.append(
                _make_finding(
                    "FINOPS-003",
                    file_path,
                    _find_line(raw, iid),
                    f"GPU instance '{iid}' ({itype}, {gpu_count} GPUs) has severe underutilization ({gpu_util}% < 15%).",
                    f"{iid}:gpu_util={gpu_util}%",
                )
            )
        if cpu_util is not None and float(cpu_util) < 5.0 and (net_mb is None or float(net_mb) < 5.0) and idle_days >= 7:
            findings.append(
                _make_finding(
                    "FINOPS-004",
                    file_path,
                    _find_line(raw, iid),
                    f"Zombie compute instance '{iid}' idle for {idle_days} days (CPU={cpu_util}%, Net={net_mb} MB/day).",
                    f"{iid}:cpu={cpu_util}% idle={idle_days}d",
                )
            )
        if any(itype.startswith(pref) for pref in LEGACY_INSTANCE_PREFIXES):
            findings.append(
                _make_finding(
                    "FINOPS-010",
                    file_path,
                    _find_line(raw, itype),
                    f"Legacy compute generation '{itype}' on '{iid}' incurs higher cost-per-vCPU than current-gen/Graviton.",
                    f"{iid}:{itype}",
                )
            )
        if env in NONPROD_ENVS and (schedule is False or schedule in (None, "", "24x7")):
            findings.append(
                _make_finding(
                    "FINOPS-015",
                    file_path,
                    _find_line(raw, iid),
                    f"Non-production instance '{iid}' ({env}) runs 24x7 without an off-hours shutdown schedule.",
                    f"{iid}:env={env}",
                )
            )
        if workload_class in {"batch", "stateless", "ci-runner", "spot-eligible"} and pricing == "on-demand":
            findings.append(
                _make_finding(
                    "FINOPS-020",
                    file_path,
                    _find_line(raw, iid),
                    f"Spot-eligible {workload_class} instance '{iid}' runs 100% On-Demand without Spot/Preemptible capacity.",
                    f"{iid}:pricing={pricing}",
                )
            )

    # FINOPS-005, FINOPS-010: Block storage volumes
    volumes = data.get("volumes", []) if isinstance(data.get("volumes"), list) else []
    for vol in volumes:
        if not isinstance(vol, dict):
            continue
        vid = str(vol.get("id", "volume"))
        state = str(vol.get("state", "")).lower()
        vtype = str(vol.get("volumeType", "")).lower()
        if state in {"available", "unattached", "orphaned"} or vol.get("attached") is False:
            findings.append(
                _make_finding(
                    "FINOPS-005",
                    file_path,
                    _find_line(raw, vid),
                    f"Orphaned unattached storage volume '{vid}' ({vol.get('sizeGiB', '?')} GiB) incurring idle storage charges.",
                    f"{vid}:state={state}",
                )
            )
        if vtype in {"gp2", "standard", "pd-standard-legacy"}:
            findings.append(
                _make_finding(
                    "FINOPS-010",
                    file_path,
                    _find_line(raw, vid),
                    f"Legacy block storage volume '{vid}' uses '{vtype}' instead of modern cost-efficient gp3.",
                    f"{vid}:type={vtype}",
                )
            )

    # FINOPS-006: Unassociated Elastic / Static Public IPs
    public_ips = data.get("publicIps", []) if isinstance(data.get("publicIps"), list) else []
    for ip in public_ips:
        if not isinstance(ip, dict):
            continue
        ipid = str(ip.get("id", ip.get("address", "eip")))
        if ip.get("associated") is False or not ip.get("associationId"):
            findings.append(
                _make_finding(
                    "FINOPS-006",
                    file_path,
                    _find_line(raw, ipid),
                    f"Unassociated public IPv4 address '{ipid}' incurs continuous idle IP charges.",
                    ipid,
                )
            )

    # FINOPS-007: Idle NAT Gateways or missing VPC Gateway Endpoints
    nats = data.get("natGateways", []) if isinstance(data.get("natGateways"), list) else []
    for nat in nats:
        if not isinstance(nat, dict):
            continue
        nid = str(nat.get("id", "nat"))
        bytes_out = float(nat.get("bytesOut7d", 0) or 0)
        has_vpce = nat.get("s3GatewayEndpointConfigured", True)
        if bytes_out == 0 or has_vpce is False:
            findings.append(
                _make_finding(
                    "FINOPS-007",
                    file_path,
                    _find_line(raw, nid),
                    f"NAT Gateway '{nid}' has zero active traffic ({bytes_out} bytes) or lacks zero-cost S3/GCS VPC Gateway Endpoint.",
                    f"{nid}:bytes={bytes_out},vpce={has_vpce}",
                )
            )

    # FINOPS-008 & FINOPS-009: Kubernetes workloads FinOps JSON
    k8s_workloads = data.get("k8sWorkloads", []) if isinstance(data.get("k8sWorkloads"), list) else []
    for wl in k8s_workloads:
        if not isinstance(wl, dict):
            continue
        wname = str(wl.get("name", "workload"))
        req_cpu = wl.get("cpuRequestMillicores")
        p95_cpu = wl.get("cpuP95Millicores")
        req_mem = wl.get("memoryRequestMiB")
        p95_mem = wl.get("memoryP95MiB")
        if req_cpu is None or req_mem is None or wl.get("hasLimits") is False:
            findings.append(
                _make_finding(
                    "FINOPS-008",
                    file_path,
                    _find_line(raw, wname),
                    f"Kubernetes workload '{wname}' missing explicit CPU/memory requests or limits.",
                    f"{wname}:missing_requests",
                )
            )
        elif (p95_cpu and float(req_cpu) > 3.0 * float(p95_cpu)) or (p95_mem and float(req_mem) > 3.0 * float(p95_mem)):
            findings.append(
                _make_finding(
                    "FINOPS-008",
                    file_path,
                    _find_line(raw, wname),
                    f"Kubernetes workload '{wname}' over-provisioned >3x P95 (reqCPU={req_cpu}m vs p95={p95_cpu}m, reqMem={req_mem}Mi vs p95={p95_mem}Mi).",
                    f"{wname}:overprovisioned",
                )
            )
        if wl.get("hpaEnabled") is False and wl.get("vpaEnabled") is False and wl.get("karpenterConsolidation") is False:
            findings.append(
                _make_finding(
                    "FINOPS-009",
                    file_path,
                    _find_line(raw, wname),
                    f"Kubernetes workload '{wname}' has no HPA, VPA, or Karpenter consolidation configured.",
                    f"{wname}:no_autoscaling",
                )
            )

    # FINOPS-011: Object storage lifecycle policies
    buckets = data.get("buckets", []) if isinstance(data.get("buckets"), list) else []
    for b in buckets:
        if not isinstance(b, dict):
            continue
        bname = str(b.get("name", "bucket"))
        if b.get("lifecyclePolicyEnabled") is False or (isinstance(b.get("lifecycleRules"), list) and len(b["lifecycleRules"]) == 0):
            findings.append(
                _make_finding(
                    "FINOPS-011",
                    file_path,
                    _find_line(raw, bname),
                    f"Object storage bucket '{bname}' lacks lifecycle tiering or object expiration rules.",
                    bname,
                )
            )

    # FINOPS-012: Stale snapshots > 90 days
    snapshots = data.get("snapshots", []) if isinstance(data.get("snapshots"), list) else []
    for snap in snapshots:
        if not isinstance(snap, dict):
            continue
        sid = str(snap.get("id", "snapshot"))
        age = int(snap.get("ageDays", 0) or 0)
        if age > 90 and not snap.get("legalHold", False):
            findings.append(
                _make_finding(
                    "FINOPS-012",
                    file_path,
                    _find_line(raw, sid),
                    f"Stale storage snapshot '{sid}' retained for {age} days (> 90-day policy) without legal hold.",
                    f"{sid}:age={age}d",
                )
            )

    # FINOPS-013: Cross-AZ / Internet Egress anti-patterns
    net_flows = data.get("networkTransfer", {}) if isinstance(data.get("networkTransfer"), dict) else {}
    if net_flows:
        cross_az_gb = float(net_flows.get("crossAzGBPerMonth", 0) or 0)
        topo_routing = net_flows.get("topologyAwareRoutingEnabled", True)
        if cross_az_gb > 5000.0 or topo_routing is False:
            findings.append(
                _make_finding(
                    "FINOPS-013",
                    file_path,
                    _find_line(raw, "networkTransfer"),
                    f"Excessive cross-AZ data transfer ({cross_az_gb} GB/mo) or Topology-Aware Routing disabled.",
                    f"crossAzGB={cross_az_gb},topo={topo_routing}",
                )
            )

    # FINOPS-014: Unbounded log retention / prod debug logs
    log_groups = data.get("logGroups", []) if isinstance(data.get("logGroups"), list) else []
    for lg in log_groups:
        if not isinstance(lg, dict):
            continue
        lname = str(lg.get("name", "log-group"))
        ret = lg.get("retentionDays")
        lvl = str(lg.get("logLevel", "")).upper()
        env = str(lg.get("environment", "prod")).lower()
        if ret is None or int(ret) == 0 or int(ret) > 365 or (env in {"prod", "production"} and lvl == "DEBUG"):
            findings.append(
                _make_finding(
                    "FINOPS-014",
                    file_path,
                    _find_line(raw, lname),
                    f"Log group '{lname}' has unbounded hot retention ({ret} days) or verbose DEBUG logging in {env}.",
                    f"{lname}:retention={ret},level={lvl}",
                )
            )

    # FINOPS-016: Commitment coverage & utilization
    commitments = data.get("commitments", {}) if isinstance(data.get("commitments"), dict) else {}
    if commitments:
        cov = commitments.get("coveragePct")
        util = commitments.get("utilizationPct")
        if (cov is not None and float(cov) < 60.0) or (util is not None and float(util) < 80.0):
            findings.append(
                _make_finding(
                    "FINOPS-016",
                    file_path,
                    _find_line(raw, "commitments"),
                    f"Suboptimal CUD/Savings Plan efficiency (coverage={cov}% < 60% or utilization={util}% < 80%).",
                    f"coverage={cov}%,utilization={util}%",
                )
            )

    # FINOPS-017: Over-provisioned managed databases
    dbs = data.get("databases", []) if isinstance(data.get("databases"), list) else []
    for db in dbs:
        if not isinstance(db, dict):
            continue
        dbid = str(db.get("id", "db"))
        cpu = db.get("cpuUtilizationPct")
        env = str(db.get("environment", "")).lower()
        multi_az = bool(db.get("multiAz", False))
        if (cpu is not None and float(cpu) < 10.0) or (env in NONPROD_ENVS and multi_az):
            findings.append(
                _make_finding(
                    "FINOPS-017",
                    file_path,
                    _find_line(raw, dbid),
                    f"Managed database '{dbid}' is over-provisioned (CPU={cpu}%) or enables unnecessary Multi-AZ in {env}.",
                    f"{dbid}:cpu={cpu}%,multiAz={multi_az}",
                )
            )

    # FINOPS-018: Cloud budgets & cost anomaly detection
    gov = data.get("finopsGovernance", {}) if isinstance(data.get("finopsGovernance"), dict) else {}
    if gov:
        if gov.get("budgetAlertsEnabled") is False or gov.get("anomalyDetectionEnabled") is False:
            findings.append(
                _make_finding(
                    "FINOPS-018",
                    file_path,
                    _find_line(raw, "finopsGovernance"),
                    "Cloud budget threshold alerts or automated cost anomaly detection is disabled.",
                    json.dumps(gov)[:120],
                )
            )

    # FINOPS-019: Abandoned Load Balancers
    lbs = data.get("loadBalancers", []) if isinstance(data.get("loadBalancers"), list) else []
    for lb in lbs:
        if not isinstance(lb, dict):
            continue
        lbid = str(lb.get("id", "lb"))
        targets = int(lb.get("healthyTargets", 0) or 0)
        reqs = int(lb.get("requests7d", 0) or 0)
        if targets == 0 or reqs == 0:
            findings.append(
                _make_finding(
                    "FINOPS-019",
                    file_path,
                    _find_line(raw, lbid),
                    f"Abandoned load balancer '{lbid}' has {targets} healthy targets and {reqs} requests over 7 days.",
                    f"{lbid}:targets={targets},reqs={reqs}",
                )
            )

    return findings


def _audit_terraform_or_yaml(content: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if re.search(r'type\s*=\s*"gp2"|volume_type\s*=\s*"gp2"', s):
            findings.append(
                _make_finding("FINOPS-010", file_path, idx, "Terraform volume provisions legacy gp2 instead of gp3.", s)
            )
        if re.search(r'instance_type\s*=\s*"(m4|c4|r4|t2)\.', s):
            findings.append(
                _make_finding("FINOPS-010", file_path, idx, "Terraform provisions legacy compute family instead of current-gen/Graviton.", s)
            )
        if re.search(r"retention_in_days\s*=\s*0\b", s):
            findings.append(
                _make_finding("FINOPS-014", file_path, idx, "CloudWatch Log Group configured with infinite retention (retention_in_days = 0).", s)
            )
        if re.search(r"multi_az\s*=\s*true", s) and re.search(r"(dev|staging|test|qa)", content, re.IGNORECASE):
            findings.append(
                _make_finding("FINOPS-017", file_path, idx, "Multi-AZ managed database enabled inside a non-production Terraform configuration.", s)
            )
        if re.search(r"topologyAwareHints:\s*Disabled|trafficDistribution:\s*Any", s):
            findings.append(
                _make_finding("FINOPS-013", file_path, idx, "Kubernetes service disables topology-aware in-AZ routing.", s)
            )
    if "kind: Deployment" in content and "resources:" not in content:
        findings.append(
            _make_finding("FINOPS-008", file_path, 1, "Kubernetes Deployment omits container resources.requests and limits.", "missing resources block")
        )
    if "resource \"aws_s3_bucket\"" in content and "aws_s3_bucket_lifecycle_configuration" not in content:
        findings.append(
            _make_finding("FINOPS-011", file_path, _find_line(content, "aws_s3_bucket"), "Terraform aws_s3_bucket lacks aws_s3_bucket_lifecycle_configuration.", "missing lifecycle")
        )
    return findings


def audit_file(path: Path) -> list[Finding]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    fpath = str(path)
    suffix = path.suffix.lower()
    if suffix == ".json":
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []
        if isinstance(data, dict):
            return _audit_finops_json(data, raw, fpath)
        return []
    if suffix in {".tf", ".hcl", ".yaml", ".yml"}:
        return _audit_terraform_or_yaml(raw, fpath)
    return []


def audit_path(target: Path) -> list[Finding]:
    findings: list[Finding] = []
    if target.is_file():
        findings.extend(audit_file(target))
    elif target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file() and p.suffix.lower() in {".json", ".tf", ".hcl", ".yaml", ".yml"}:
                findings.extend(audit_file(p))
    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.rule_id, f.file_path, f.line))
    return findings


def build_report(findings: list[Finding], target: str, fail_on: str) -> dict[str, Any]:
    by_sev = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    threshold = SEVERITY_RANK.get(fail_on, 99) if fail_on != "NONE" else 99
    passed = not any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings)
    core = {
        "tool": {"id": TOOL_ID, "sku": SKU_ID, "product": PRODUCT_NAME, "pillar": PILLAR, "version": VERSION},
        "target": target,
        "fail_on": fail_on,
        "gate_passed": passed,
        "summary": {"total_findings": len(findings), "by_severity": by_sev},
        "findings": [f.to_dict() for f in findings],
    }
    core["sha256"] = hashlib.sha256(json.dumps(core, sort_keys=True).encode("utf-8")).hexdigest()
    return core


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{PRODUCT_NAME} ({SKU_ID} / {TOOL_ID}) — {PILLAR}")
    parser.add_argument("target", help="FinOps FOCUS 1.0 JSON, cloud inventory snapshot, Terraform .tf, K8s YAML, or directory")
    parser.add_argument("--fail-on", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
    parser.add_argument("--format", default="text", choices=["text", "json"])
    args = parser.parse_args(argv)

    p = Path(args.target)
    if not p.exists():
        print(f"[ERROR] Target path does not exist: {p}", file=sys.stderr)
        return 2

    findings = audit_path(p)
    report = build_report(findings, str(p), args.fail_on)
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "PASS" if report["gate_passed"] else "FAIL"
        print(f"=== {PRODUCT_NAME} ({SKU_ID} / {TOOL_ID}) | Status: {status} | Findings: {len(findings)} ===")
        for f in findings:
            print(f"  [{f.severity:8s}] {f.rule_id} {f.file_path}:{f.line} — {f.title}")
        print(f"SHA-256: {report['sha256']}")
    return 0 if report["gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
