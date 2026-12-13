#!/usr/bin/env python3
"""
Book268 Companion Lab -- Module 1: Kubernetes FinOps, Right-Sizing & Spot Resilience Auditor.
18 deterministic static audit rules (KFN001-KFN018) with OASIS SARIF 2.1.0 & JSON scorecards.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

SEVERITY_WEIGHTS = {
    "CRITICAL": 18,
    "HIGH": 11,
    "MEDIUM": 5,
    "LOW": 2,
}

SARIF_LEVELS = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

RULE_CATALOG: dict[str, dict[str, str]] = {
    "KFN001": {
        "title": "Container missing CPU or memory resource requests",
        "severity": "CRITICAL",
        "remediation": "Set explicit CPU and memory requests based on P95 production usage for accurate bin-packing.",
    },
    "KFN002": {
        "title": "Container missing memory limit risks noisy-neighbor node OOM",
        "severity": "CRITICAL",
        "remediation": "Set memory limit equal to memory request (Guaranteed memory QoS) to prevent node eviction cascades.",
    },
    "KFN003": {
        "title": "Overly tight CPU limit causes CFS quota throttling latency spikes",
        "severity": "HIGH",
        "remediation": "Avoid hard low CPU limits on latency-sensitive web APIs or size CPU limits >= 2x P99 burst.",
    },
    "KFN004": {
        "title": "Severe request over-provisioning waste (>3x P95 usage)",
        "severity": "HIGH",
        "remediation": "Right-size CPU/memory requests to 1.2x-1.35x observed P95 usage via VPA or FinOps automation.",
    },
    "KFN005": {
        "title": "Spot-eligible workload missing PodDisruptionBudget (PDB)",
        "severity": "CRITICAL",
        "remediation": "Attach a PodDisruptionBudget with minAvailable >= 1 or maxUnavailable <= 25% for multi-replica apps.",
    },
    "KFN006": {
        "title": "Spot workload runs single replica without On-Demand fallback",
        "severity": "CRITICAL",
        "remediation": "Run >= 2 replicas with On-Demand base capacity or weighted topology/nodePool fallback.",
    },
    "KFN007": {
        "title": "Missing topologySpreadConstraints concentrates pods in one AZ/node",
        "severity": "HIGH",
        "remediation": "Add topologySpreadConstraints across topology.kubernetes.io/zone and kubernetes.io/hostname.",
    },
    "KFN008": {
        "title": "Missing preStop lifecycle hook drops in-flight HTTP/gRPC traffic on Spot drain",
        "severity": "HIGH",
        "remediation": "Add preStop sleep/drain hook (5-15s) so Service/Ingress endpoints deregister before SIGTERM.",
    },
    "KFN009": {
        "title": "terminationGracePeriodSeconds too short or exceeds Spot 120s notice window",
        "severity": "MEDIUM",
        "remediation": "Configure terminationGracePeriodSeconds between 30s and 95s for clean Spot 2-minute drain.",
    },
    "KFN010": {
        "title": "Missing FinOps cost-allocation labels (team, service, env, cost-center)",
        "severity": "MEDIUM",
        "remediation": "Enforce mandatory FinOps labels via admission policy for accurate showback/chargeback.",
    },
    "KFN011": {
        "title": "HPA and VPA both mutating CPU target simultaneously causing thrashing",
        "severity": "HIGH",
        "remediation": "Restrict VPA to memory-only (controlledResources: [memory]) or Off mode when HPA scales on CPU.",
    },
    "KFN012": {
        "title": "Stateful singleton or database incorrectly scheduled onto preemptible Spot nodes",
        "severity": "CRITICAL",
        "remediation": "Pin stateful primaries and quorum databases to On-Demand / CUD / Savings-Plan nodes.",
    },
    "KFN013": {
        "title": "Spot node pool relies on fewer than 4 diversified instance families",
        "severity": "HIGH",
        "remediation": "Diversify Karpenter/ASG Spot pools across >= 4 instance families and >= 2 generations to cut interruptions.",
    },
    "KFN014": {
        "title": "Cluster autoscaler / Karpenter consolidation or TTL expiration disabled",
        "severity": "MEDIUM",
        "remediation": "Enable consolidationPolicy=WhenEmptyOrUnderutilized and node expireAfter <= 720h.",
    },
    "KFN015": {
        "title": "Orphaned unattached PersistentVolumeClaim or legacy gp2 storage class",
        "severity": "MEDIUM",
        "remediation": "Migrate gp2 volumes to gp3 and reap unattached PVCs older than 7 days.",
    },
    "KFN016": {
        "title": "Idle LoadBalancer Service without active endpoints wastes fixed hourly cost",
        "severity": "MEDIUM",
        "remediation": "Consolidate Services behind shared Ingress/Gateway API and delete zero-endpoint LoadBalancers.",
    },
    "KFN017": {
        "title": "Non-production namespace lacks off-hours scale-to-zero schedule",
        "severity": "LOW",
        "remediation": "Schedule dev/staging clusters to scale to zero nights and weekends (65%+ compute reduction).",
    },
    "KFN018": {
        "title": "Readiness probe missing causes Spot replacement pods to blackhole traffic",
        "severity": "MEDIUM",
        "remediation": "Define readinessProbe with tight periodSeconds so replacement pods receive traffic only when warm.",
    },
}

REQUIRED_FINOPS_LABELS = ("team", "service", "env", "cost-center")


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    message: str
    source: str
    workload: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "source": self.source,
            "workload": self.workload,
            "remediation": self.remediation,
        }


def parse_cpu_millicores(val: Any) -> int:
    """Parse Kubernetes CPU string ('250m', '1.5', 2) into integer millicores."""
    if val is None or val == "":
        return 0
    if isinstance(val, (int, float)):
        return int(round(float(val) * 1000))
    s = str(val).strip()
    if s.endswith("m"):
        return int(round(float(s[:-1])))
    return int(round(float(s) * 1000))


def parse_memory_mib(val: Any) -> int:
    """Parse Kubernetes memory string ('512Mi', '2Gi', '1000M') into integer MiB."""
    if val is None or val == "":
        return 0
    if isinstance(val, (int, float)):
        return int(round(float(val) / (1024 * 1024)))
    s = str(val).strip()
    units = [
        ("Ti", 1024 * 1024),
        ("Gi", 1024),
        ("Mi", 1),
        ("Ki", 1 / 1024),
        ("T", 1000**4 / (1024**2)),
        ("G", 1000**3 / (1024**2)),
        ("M", 1000**2 / (1024**2)),
        ("K", 1000 / (1024**2)),
    ]
    for suf, mult in units:
        if s.endswith(suf):
            return int(round(float(s[: -len(suf)]) * mult))
    return int(round(float(s) / (1024 * 1024)))


def audit_k8s_finops_spec(spec: dict[str, Any], source_name: str = "workload.json") -> list[AuditFinding]:
    """Run all 18 Kubernetes FinOps & Spot resilience rules (KFN001-KFN018) on a workload/cluster spec."""
    findings: list[AuditFinding] = []
    name = str(spec.get("name", "unnamed-workload"))

    def add(rule_id: str, msg: str) -> None:
        meta = RULE_CATALOG[rule_id]
        findings.append(
            AuditFinding(
                rule_id=rule_id,
                severity=meta["severity"],
                message=msg,
                source=source_name,
                workload=name,
                remediation=meta["remediation"],
            )
        )

    res = spec.get("resources", {})
    req = res.get("requests", {})
    lim = res.get("limits", {})
    cpu_req_m = parse_cpu_millicores(req.get("cpu"))
    mem_req_mi = parse_memory_mib(req.get("memory"))
    cpu_lim_m = parse_cpu_millicores(lim.get("cpu"))
    mem_lim_mi = parse_memory_mib(lim.get("memory"))

    # KFN001: Missing requests
    if cpu_req_m <= 0 or mem_req_mi <= 0:
        add("KFN001", f"Missing resource requests (cpu={cpu_req_m}m, memory={mem_req_mi}Mi).")

    # KFN002: Missing memory limit
    if mem_lim_mi <= 0:
        add("KFN002", "Container has no memory limit; unbounded leaks can trigger node-wide OOMKills.")

    # KFN003: Tight CPU limit throttling risk
    latency_sensitive = bool(spec.get("latency_sensitive", True))
    p99_cpu_m = int(spec.get("observed_p99_cpu_m", 0) or 0)
    if latency_sensitive and cpu_lim_m > 0:
        if cpu_req_m > 0 and cpu_lim_m <= cpu_req_m:
            add("KFN003", f"Hard CPU limit ({cpu_lim_m}m) <= request ({cpu_req_m}m) triggers CFS throttling.")
        elif p99_cpu_m > 0 and cpu_lim_m < int(p99_cpu_m * 1.5):
            add("KFN003", f"CPU limit ({cpu_lim_m}m) is below 1.5x observed P99 burst ({p99_cpu_m}m).")

    # KFN004: Over-provisioning waste (>3x P95)
    p95_cpu_m = int(spec.get("observed_p95_cpu_m", 0) or 0)
    p95_mem_mi = int(spec.get("observed_p95_mem_mi", 0) or 0)
    if (p95_cpu_m > 0 and cpu_req_m > p95_cpu_m * 3) or (p95_mem_mi > 0 and mem_req_mi > p95_mem_mi * 3):
        add("KFN004", f"Severe over-provisioning: req=({cpu_req_m}m,{mem_req_mi}Mi) vs P95=({p95_cpu_m}m,{p95_mem_mi}Mi).")

    # Spot & resilience checks
    spot_enabled = bool(spec.get("spot_enabled", False))
    replicas = int(spec.get("replicas", 1) or 0)
    has_pdb = bool(spec.get("has_pdb", False))
    on_demand_base = int(spec.get("on_demand_base_replicas", 0) or 0)

    # KFN005: Missing PDB
    if (spot_enabled or replicas >= 2) and not has_pdb:
        add("KFN005", "Workload lacks a PodDisruptionBudget to guard rolling upgrades and Spot drains.")

    # KFN006: Single replica on Spot without OD fallback
    if spot_enabled and replicas < 2 and on_demand_base < 1:
        add("KFN006", "Single-replica Spot workload has no On-Demand fallback; interruption causes hard outage.")

    # KFN007: Topology spread
    if replicas >= 2 and not bool(spec.get("has_topology_spread", False)):
        add("KFN007", "Multi-replica workload lacks topologySpreadConstraints across zones/nodes.")

    # KFN008: preStop hook
    if (spot_enabled or latency_sensitive) and not bool(spec.get("has_prestop_hook", False)):
        add("KFN008", "Missing preStop lifecycle hook drops in-flight requests during Spot/drain SIGTERM.")

    # KFN009: terminationGracePeriodSeconds
    grace_s = int(spec.get("termination_grace_seconds", 30) or 0)
    if spot_enabled and (grace_s < 30 or grace_s > 95):
        add("KFN009", f"terminationGracePeriodSeconds={grace_s}s outside safe 30..95s Spot 2-minute drain budget.")

    # KFN010: Mandatory FinOps labels
    labels = spec.get("labels", {}) or {}
    missing_lbl = [k for k in REQUIRED_FINOPS_LABELS if not str(labels.get(k, "")).strip()]
    if missing_lbl:
        add("KFN010", f"Missing FinOps allocation labels: {', '.join(missing_lbl)}.")

    # KFN011: HPA + VPA CPU conflict
    hpa_metrics = [str(m).lower() for m in spec.get("hpa_metrics", [])]
    vpa_mode = str(spec.get("vpa_mode", "Off"))
    vpa_resources = [str(r).lower() for r in spec.get("vpa_controlled_resources", ["cpu", "memory"])]
    if "cpu" in hpa_metrics and vpa_mode in ("Auto", "Recreate", "Initial") and "cpu" in vpa_resources:
        add("KFN011", "HPA scales on CPU while VPA mutates CPU requests simultaneously (oscillation thrash).")

    # KFN012: Stateful primary on Spot
    if bool(spec.get("is_stateful_primary", False)) and spot_enabled:
        add("KFN012", "Stateful primary/database scheduled onto preemptible Spot capacity risks data unavailability.")

    # KFN013: Spot instance family diversification
    spot_families = list(spec.get("spot_instance_families", []))
    if spot_enabled and len(set(spot_families)) < 4:
        add("KFN013", f"Spot pool uses only {len(set(spot_families))} instance families (<4 minimum diversification).")

    # KFN014: Node consolidation / expiry
    if not bool(spec.get("consolidation_enabled", True)) or int(spec.get("node_expire_hours", 168) or 0) > 720:
        add("KFN014", "Cluster autoscaler consolidation disabled or node_expire_hours > 720h.")

    # KFN015: Orphan PVC / legacy gp2
    if bool(spec.get("has_orphan_pvc", False)) or str(spec.get("storage_class", "gp3")).lower() == "gp2":
        add("KFN015", "Orphaned PVC detected or legacy gp2 storage class used instead of cost-efficient gp3.")

    # KFN016: Idle LoadBalancer
    if bool(spec.get("has_load_balancer", False)) and int(spec.get("active_lb_endpoints", 1) or 0) == 0:
        add("KFN016", "LoadBalancer Service has 0 active endpoints while accruing fixed hourly cloud charges.")

    # KFN017: Non-prod off-hours schedule
    env = str(labels.get("env", "prod")).lower()
    if env in ("dev", "staging", "qa") and not bool(spec.get("off_hours_scale_to_zero", False)):
        add("KFN017", f"Non-production env='{env}' runs 24/7 without nights/weekends scale-to-zero schedule.")

    # KFN018: Readiness probe
    if not bool(spec.get("has_readiness_probe", False)):
        add("KFN018", "Missing readinessProbe exposes cold Spot replacement pods to premature live traffic.")

    return findings


def compute_finops_scorecard(findings: list[AuditFinding]) -> dict[str, Any]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHTS.get(f.severity, 0)
    score = max(0, 100 - penalty)
    if score >= 92 and counts["CRITICAL"] == 0 and counts["HIGH"] == 0:
        grade = "A"
    elif score >= 80 and counts["CRITICAL"] == 0:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"
    return {
        "score": score,
        "grade": grade,
        "release_blocked": counts["CRITICAL"] > 0 or counts["HIGH"] > 0,
        "total_findings": len(findings),
        "severity_counts": counts,
    }


def export_sarif_210(findings: list[AuditFinding], tool_version: str = "2027.1.0") -> dict[str, Any]:
    rules_payload = [
        {
            "id": rid,
            "name": meta["title"],
            "shortDescription": {"text": meta["title"]},
            "defaultConfiguration": {"level": SARIF_LEVELS[meta["severity"]]},
            "properties": {"severity": meta["severity"], "remediation": meta["remediation"]},
        }
        for rid, meta in sorted(RULE_CATALOG.items())
    ]
    results_payload = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVELS.get(f.severity, "warning"),
            "message": {"text": f"[{f.workload}] {f.message} Remediation: {f.remediation}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.source}, "region": {"startLine": 1}}}],
            "properties": {"workload": f.workload, "severity": f.severity},
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeStudioK8sFinOpsAuditor",
                        "version": tool_version,
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }


def audit_spec_report_json(spec: dict[str, Any], source_name: str = "workload.json") -> dict[str, Any]:
    findings = audit_k8s_finops_spec(spec, source_name=source_name)
    scorecard = compute_finops_scorecard(findings)
    sarif = export_sarif_210(findings)
    return {
        "scorecard": scorecard,
        "findings": [f.to_dict() for f in findings],
        "sarif_json": json.dumps(sarif, indent=2),
    }
