#!/usr/bin/env python3
"""
Kubernetes Ingress, Gateway API, NetworkPolicy & HPA Economic-DoS Resilience Auditor.

Zero-dependency Python 3 standard-library auditor implementing 15 deterministic
rules (ING-001 through ING-015) plus the Denial-of-Wallet (Economic-DoS) HPA &
Cluster Autoscaler cost/scaling modeler `model_hpa_burst_cost()`, aligned with
Laabe Studio interactive calculator `tool_313`
(tool_313_kubernetes_hpa_cluster_autoscaler_monthly_cost_modeler.html).

Usage:
    PYTHONDONTWRITEBYTECODE=1 python3 -B k8s_ingress_hpa_resilience_auditor.py \
        --config k8s_ingress_bundle.json --fail-on HIGH --json
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import math
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

SEVERITY_ORDER: Dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

DANGEROUS_SNIPPET_ANNOTATIONS = (
    "nginx.ingress.kubernetes.io/configuration-snippet",
    "nginx.ingress.kubernetes.io/server-snippet",
    "nginx.ingress.kubernetes.io/stream-snippet",
    "nginx.ingress.kubernetes.io/location-snippet",
    "haproxy.org/backend-config-snippet",
)

RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "ING-001": {
        "title": "Kubernetes Ingress or Gateway API Listener Missing TLS Termination",
        "severity": "CRITICAL",
        "cwe": "CWE-319",
        "owasp_api": "API8:2023",
        "remediation": (
            "Configure spec.tls with cert-manager TLS Secrets on every Ingress or use HTTPS "
            "listeners with valid certificateRefs on Gateway API resources."
        ),
    },
    "ING-002": {
        "title": "Ingress SSL Redirect or Edge HSTS Annotation Disabled",
        "severity": "HIGH",
        "cwe": "CWE-319",
        "owasp_api": "API8:2023",
        "remediation": (
            "Enable ssl-redirect='true', force-ssl-redirect='true', and hsts='true' on Ingress "
            "controllers or enforce RequestRedirect (301/308) on HTTP Gateway routes."
        ),
    },
    "ING-003": {
        "title": "Dangerous Ingress Configuration Snippet Annotation Enabled (Config Injection)",
        "severity": "CRITICAL",
        "cwe": "CWE-94",
        "owasp_api": "API8:2023",
        "remediation": (
            "Remove configuration-snippet/server-snippet/stream-snippet annotations, disable "
            "allow-snippet-annotations in the controller, and migrate to typed Gateway API filters."
        ),
    },
    "ING-004": {
        "title": "Plaintext Ingress-to-Backend Traffic Without Service Mesh STRICT mTLS",
        "severity": "HIGH",
        "cwe": "CWE-319",
        "owasp_api": "API8:2023",
        "remediation": (
            "Configure backend-protocol='HTTPS' with backend TLS verification or enforce "
            "Istio/Linkerd PeerAuthentication mode=STRICT in the target namespace."
        ),
    },
    "ING-005": {
        "title": "Missing or Unbounded Ingress Request Body Size Limit",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "owasp_api": "API4:2023",
        "remediation": (
            "Set nginx.ingress.kubernetes.io/proxy-body-size (e.g., '2m' or '8m') or Gateway "
            "maxRequestBytes so multi-gigabyte uploads cannot exhaust ingress worker memory."
        ),
    },
    "ING-006": {
        "title": "Application Namespace Missing Default-Deny NetworkPolicy",
        "severity": "CRITICAL",
        "cwe": "CWE-284",
        "owasp_api": "API5:2023",
        "remediation": (
            "Deploy a default-deny-all NetworkPolicy (podSelector: {}, policyTypes: [Ingress, Egress]) "
            "in every workload namespace before adding explicit gateway-to-service allow rules."
        ),
    },
    "ING-007": {
        "title": "Overly Permissive NetworkPolicy Allowing Traffic From Any Namespace or Pod",
        "severity": "HIGH",
        "cwe": "CWE-284",
        "owasp_api": "API5:2023",
        "remediation": (
            "Restrict ingress NetworkPolicy rules strictly to the ingress/gateway namespace and "
            "gateway controller pod labels; eliminate empty namespaceSelector: {} / podSelector: {}."
        ),
    },
    "ING-008": {
        "title": "Gateway API ReferenceGrant Overly Broad or Exposing Cross-Namespace Secrets",
        "severity": "HIGH",
        "cwe": "CWE-269",
        "owasp_api": "API5:2023",
        "remediation": (
            "Scope ReferenceGrant from/to lists to exact namespaces and named Services; never "
            "grant wildcard or cross-namespace access to TLS private key Secrets."
        ),
    },
    "ING-009": {
        "title": "Direct-to-Origin WAF Bypass or Client IP SNAT Loss on LoadBalancer Service",
        "severity": "HIGH",
        "cwe": "CWE-290",
        "owasp_api": "API8:2023",
        "remediation": (
            "Set externalTrafficPolicy=Local to preserve true client IPs and lock "
            "loadBalancerSourceRanges exclusively to Cloud WAF / CDN egress CIDRs."
        ),
    },
    "ING-010": {
        "title": "Unbounded HPA maxReplicas Creating Denial-of-Wallet (Economic-DoS) Exposure",
        "severity": "CRITICAL",
        "cwe": "CWE-770",
        "owasp_api": "API4:2023",
        "remediation": (
            "Set a FinOps-validated HPA maxReplicas ceiling (<= 200 per service tier) paired "
            "with upstream token-bucket throttling and model worst-case spend with tool_313."
        ),
    },
    "ING-011": {
        "title": "HPA Missing Scale-Up Rate-Limiting Policy (Instant Replica Explosion Risk)",
        "severity": "HIGH",
        "cwe": "CWE-770",
        "owasp_api": "API4:2023",
        "remediation": (
            "Configure HPA behavior.scaleUp with bounded policies (e.g., max 50% or 10 pods "
            "per 60s) and stabilizationWindowSeconds >= 30 to absorb transient bot spikes."
        ),
    },
    "ING-012": {
        "title": "HPA Missing or Short Scale-Down Stabilization Window (Pod Thrashing Risk)",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "owasp_api": "API4:2023",
        "remediation": (
            "Configure behavior.scaleDown.stabilizationWindowSeconds >= 180 (300s recommended) "
            "to prevent rapid scale-down thrashing and cold-start latency spikes."
        ),
    },
    "ING-013": {
        "title": "Workload Deployment Missing CPU/Memory Requests or Limits Required by HPA",
        "severity": "HIGH",
        "cwe": "CWE-770",
        "owasp_api": "API4:2023",
        "remediation": (
            "Define explicit container resources.requests and resources.limits for CPU and memory "
            "on every HPA-managed Deployment so autoscaling math and OOM isolation stay deterministic."
        ),
    },
    "ING-014": {
        "title": "Ingress-Facing Critical Workload Missing PodDisruptionBudget or HA minReplicas",
        "severity": "MEDIUM",
        "cwe": "CWE-693",
        "owasp_api": "API10:2023",
        "remediation": (
            "Set HPA minReplicas >= 2 across availability zones and attach a PodDisruptionBudget "
            "(minAvailable >= 1 or maxUnavailable <= 25%)."
        ),
    },
    "ING-015": {
        "title": "Cluster Autoscaler / Karpenter NodePool Missing Hard Node or vCPU Ceiling",
        "severity": "HIGH",
        "cwe": "CWE-770",
        "owasp_api": "API4:2023",
        "remediation": (
            "Configure finite max_nodes and limits.cpu / limits.memory on every Karpenter NodePool "
            "or Cluster Autoscaler node group to enforce hard cloud spend boundaries."
        ),
    },
}


@dataclasses.dataclass(frozen=True)
class IngressFinding:
    """Single deterministic finding from the Kubernetes Ingress & HPA Auditor."""

    rule_id: str
    severity: str
    title: str
    resource: str
    message: str
    remediation: str
    cwe: str
    owasp_api: str
    evidence: Dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class HpaBurstCostReport:
    """Deterministic Denial-of-Wallet / HPA scaling cost report (aligned with tool_313)."""

    baseline_rps: float
    attack_rps: float
    pod_capacity_rps: float
    min_replicas: int
    max_replicas: int
    baseline_replicas: int
    desired_attack_replicas: int
    effective_attack_replicas: int
    replicas_clamped_by_max: bool
    baseline_nodes: int
    attack_nodes_uncapped: int
    attack_nodes_effective: int
    node_cap_hit: bool
    baseline_monthly_usd: float
    attack_hourly_usd: float
    attack_event_usd: float
    projected_30d_sustained_attack_usd: float
    monthly_blast_multiplier: float
    unserved_attack_rps: float
    economic_dos_risk: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def model_hpa_burst_cost(
    baseline_rps: float,
    attack_rps: float,
    pod_capacity_rps: float,
    min_replicas: int,
    max_replicas: int,
    pod_cpu_cores: float,
    node_allocatable_cpu_cores: float,
    node_hourly_usd: float,
    cluster_max_nodes: int,
    attack_duration_hours: float = 24.0,
    target_cpu_utilization: float = 0.70,
) -> HpaBurstCostReport:
    """
    Model Kubernetes HPA + Cluster Autoscaler / Karpenter Economic-DoS (Denial-of-Wallet)
    blast radius under sustained or burst traffic spikes (aligned with tool_313).
    """
    if baseline_rps < 0 or attack_rps < 0:
        raise ValueError("baseline_rps and attack_rps must be >= 0")
    if pod_capacity_rps <= 0:
        raise ValueError("pod_capacity_rps must be > 0")
    if min_replicas < 1 or max_replicas < min_replicas:
        raise ValueError("Require 1 <= min_replicas <= max_replicas")
    if pod_cpu_cores <= 0 or node_allocatable_cpu_cores <= 0:
        raise ValueError("CPU cores must be > 0")
    if node_hourly_usd <= 0:
        raise ValueError("node_hourly_usd must be > 0")
    if cluster_max_nodes < 1:
        raise ValueError("cluster_max_nodes must be >= 1")
    if attack_duration_hours <= 0:
        raise ValueError("attack_duration_hours must be > 0")
    if not (0.1 <= target_cpu_utilization <= 1.0):
        raise ValueError("target_cpu_utilization must be within [0.1, 1.0]")

    effective_pod_rps = pod_capacity_rps * target_cpu_utilization
    baseline_replicas = max(min_replicas, min(max_replicas, math.ceil(baseline_rps / effective_pod_rps)))
    desired_attack_replicas = max(min_replicas, math.ceil(attack_rps / effective_pod_rps))
    effective_attack_replicas = min(desired_attack_replicas, max_replicas)
    replicas_clamped = desired_attack_replicas > max_replicas

    pods_per_node = max(1, math.floor(node_allocatable_cpu_cores / pod_cpu_cores))
    baseline_nodes = max(1, math.ceil(baseline_replicas / pods_per_node))
    attack_nodes_uncapped = max(1, math.ceil(effective_attack_replicas / pods_per_node))
    attack_nodes_effective = min(attack_nodes_uncapped, cluster_max_nodes)
    node_cap_hit = attack_nodes_uncapped > cluster_max_nodes

    # Effective pods actually schedulable under cluster_max_nodes
    schedulable_attack_pods = min(effective_attack_replicas, attack_nodes_effective * pods_per_node)
    max_served_rps = schedulable_attack_pods * pod_capacity_rps
    unserved_rps = max(0.0, attack_rps - max_served_rps)

    hours_per_month = 730.0
    baseline_monthly_usd = baseline_nodes * node_hourly_usd * hours_per_month
    attack_hourly_usd = attack_nodes_effective * node_hourly_usd
    attack_event_usd = attack_hourly_usd * attack_duration_hours
    projected_30d_attack_usd = attack_hourly_usd * hours_per_month
    blast_multiplier = projected_30d_attack_usd / baseline_monthly_usd if baseline_monthly_usd > 0 else 1.0

    if blast_multiplier >= 10.0 or (not replicas_clamped and max_replicas > 200):
        risk = "CRITICAL"
    elif blast_multiplier >= 4.0 or node_cap_hit:
        risk = "HIGH"
    elif blast_multiplier >= 2.0:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return HpaBurstCostReport(
        baseline_rps=round(baseline_rps, 2),
        attack_rps=round(attack_rps, 2),
        pod_capacity_rps=round(pod_capacity_rps, 2),
        min_replicas=min_replicas,
        max_replicas=max_replicas,
        baseline_replicas=baseline_replicas,
        desired_attack_replicas=desired_attack_replicas,
        effective_attack_replicas=effective_attack_replicas,
        replicas_clamped_by_max=replicas_clamped,
        baseline_nodes=baseline_nodes,
        attack_nodes_uncapped=attack_nodes_uncapped,
        attack_nodes_effective=attack_nodes_effective,
        node_cap_hit=node_cap_hit,
        baseline_monthly_usd=round(baseline_monthly_usd, 2),
        attack_hourly_usd=round(attack_hourly_usd, 2),
        attack_event_usd=round(attack_event_usd, 2),
        projected_30d_sustained_attack_usd=round(projected_30d_attack_usd, 2),
        monthly_blast_multiplier=round(blast_multiplier, 2),
        unserved_attack_rps=round(unserved_rps, 2),
        economic_dos_risk=risk,
    )


def _make_finding(
    rule_id: str,
    resource: str,
    message: str,
    evidence: Optional[Dict[str, Any]] = None,
) -> IngressFinding:
    meta = RULE_CATALOG[rule_id]
    return IngressFinding(
        rule_id=rule_id,
        severity=meta["severity"],
        title=meta["title"],
        resource=resource,
        message=message,
        remediation=meta["remediation"],
        cwe=meta["cwe"],
        owasp_api=meta["owasp_api"],
        evidence=evidence or {},
    )


def _audit_ingresses_and_gateways(cfg: Dict[str, Any], findings: List[IngressFinding]) -> None:
    mesh_strict = str(cfg.get("mesh_peer_authentication", "")).upper() == "STRICT"

    for idx, ing in enumerate(cfg.get("ingresses", [])):
        name = str(ing.get("name", f"ingress[{idx}]"))
        annotations = {str(k): str(v) for k, v in (ing.get("annotations") or {}).items()}
        tls_list = ing.get("tls") or []

        # ING-001: Missing TLS
        if not tls_list:
            findings.append(
                _make_finding(
                    "ING-001",
                    f"ingress.{name}",
                    f"Ingress '{name}' defines no spec.tls entries (plaintext exposure).",
                    {"tls": tls_list},
                )
            )

        # ING-002: SSL redirect / HSTS disabled
        ssl_redirect = annotations.get("nginx.ingress.kubernetes.io/ssl-redirect", "true").lower()
        force_ssl = annotations.get("nginx.ingress.kubernetes.io/force-ssl-redirect", "false").lower()
        hsts = annotations.get("nginx.ingress.kubernetes.io/hsts", "true").lower()
        if ssl_redirect == "false" or force_ssl == "false" or hsts == "false":
            findings.append(
                _make_finding(
                    "ING-002",
                    f"ingress.{name}.annotations",
                    (
                        f"Ingress '{name}' weakens HTTPS enforcement "
                        f"(ssl-redirect={ssl_redirect}, force-ssl-redirect={force_ssl}, hsts={hsts})."
                    ),
                    {"ssl-redirect": ssl_redirect, "force-ssl-redirect": force_ssl, "hsts": hsts},
                )
            )

        # ING-003: Dangerous snippet annotations
        found_snippets = [k for k in DANGEROUS_SNIPPET_ANNOTATIONS if k in annotations]
        if found_snippets:
            findings.append(
                _make_finding(
                    "ING-003",
                    f"ingress.{name}.snippets",
                    f"Ingress '{name}' enables dangerous raw snippet annotations: {found_snippets}.",
                    {"snippets": found_snippets},
                )
            )

        # ING-004: Plaintext backend protocol without STRICT mesh mTLS
        backend_proto = annotations.get("nginx.ingress.kubernetes.io/backend-protocol", "HTTP").upper()
        if backend_proto == "HTTP" and not mesh_strict:
            findings.append(
                _make_finding(
                    "ING-004",
                    f"ingress.{name}.backend",
                    f"Ingress '{name}' forwards plaintext HTTP to backends without STRICT mesh mTLS.",
                    {"backend_protocol": backend_proto, "mesh_strict": mesh_strict},
                )
            )

        # ING-005: Missing or unbounded request body size
        body_size = annotations.get("nginx.ingress.kubernetes.io/proxy-body-size", "").strip().lower()
        if not body_size or body_size in ("0", "0m", "0k", "unlimited"):
            findings.append(
                _make_finding(
                    "ING-005",
                    f"ingress.{name}.body_size",
                    f"Ingress '{name}' lacks a finite proxy-body-size limit (value={body_size!r}).",
                    {"proxy-body-size": body_size},
                )
            )

    # Gateway API listeners & ReferenceGrants
    for idx, gw in enumerate(cfg.get("gateways", [])):
        gname = str(gw.get("name", f"gateway[{idx}]"))
        for lidx, listener in enumerate(gw.get("listeners", [])):
            proto = str(listener.get("protocol", "HTTP")).upper()
            has_redirect = bool(listener.get("https_redirect", False))
            has_tls_ref = bool(listener.get("certificate_refs"))
            if (proto == "HTTP" and not has_redirect) or (proto == "HTTPS" and not has_tls_ref):
                findings.append(
                    _make_finding(
                        "ING-001",
                        f"gateway.{gname}.listener[{lidx}]",
                        f"Gateway '{gname}' listener[{lidx}] ({proto}) lacks TLS certificateRefs or HTTPS redirect.",
                        {"protocol": proto, "https_redirect": has_redirect, "certificate_refs": has_tls_ref},
                    )
                )

    for idx, rg in enumerate(cfg.get("reference_grants", [])):
        rname = str(rg.get("name", f"reference_grant[{idx}]"))
        from_entries = rg.get("from", [])
        to_entries = rg.get("to", [])
        wildcard_ns = any(str(f.get("namespace", "")).strip() in ("", "*") for f in from_entries)
        exposes_secret = any(str(t.get("kind", "")).lower() == "secret" for t in to_entries)
        if wildcard_ns or exposes_secret:
            findings.append(
                _make_finding(
                    "ING-008",
                    f"reference_grant.{rname}",
                    f"ReferenceGrant '{rname}' has overly broad namespace scope (wildcard={wildcard_ns}) or exposes Secrets ({exposes_secret}).",
                    {"wildcard_namespace": wildcard_ns, "exposes_secret": exposes_secret},
                )
            )


def _audit_network_and_loadbalancer(cfg: Dict[str, Any], findings: List[IngressFinding]) -> None:
    netpols = cfg.get("network_policies", [])
    has_default_deny = False
    for idx, np in enumerate(netpols):
        name = str(np.get("name", f"netpol[{idx}]"))
        pod_sel = np.get("pod_selector")
        policy_types = {str(t).lower() for t in np.get("policy_types", [])}
        ingress_rules = np.get("ingress", [])
        egress_rules = np.get("egress", [])

        if (
            pod_sel == {}
            and "ingress" in policy_types
            and "egress" in policy_types
            and not ingress_rules
            and not egress_rules
        ):
            has_default_deny = True

        # ING-007: Overly permissive ingress rules (empty namespaceSelector or podSelector)
        for rule in ingress_rules:
            for peer in rule.get("from", []):
                if peer.get("namespace_selector") == {} or (
                    "namespace_selector" not in peer and peer.get("pod_selector") == {}
                ):
                    findings.append(
                        _make_finding(
                            "ING-007",
                            f"network_policy.{name}",
                            f"NetworkPolicy '{name}' allows ingress from all namespaces or all pods ({peer}).",
                            {"peer": peer},
                        )
                    )

    if not has_default_deny:
        findings.append(
            _make_finding(
                "ING-006",
                "namespace.network_policies",
                "Namespace lacks a default-deny-all Ingress+Egress NetworkPolicy.",
                {"network_policy_count": len(netpols)},
            )
        )

    # ING-009: LoadBalancer externalTrafficPolicy & WAF origin lock-down
    lb = cfg.get("gateway_service", {})
    if lb:
        etp = str(lb.get("external_traffic_policy", "Cluster"))
        source_ranges = [str(r) for r in lb.get("load_balancer_source_ranges", [])]
        fronted_by_waf = bool(lb.get("fronted_by_cloud_waf", True))
        open_origin = (not source_ranges) or any(r in ("0.0.0.0/0", "::/0") for r in source_ranges)
        if etp != "Local" or (fronted_by_waf and open_origin):
            findings.append(
                _make_finding(
                    "ING-009",
                    "service.gateway_loadbalancer",
                    (
                        f"Gateway LoadBalancer misconfigured: externalTrafficPolicy='{etp}' "
                        f"(require 'Local'), source_ranges={source_ranges} (fronted_by_waf={fronted_by_waf})."
                    ),
                    {
                        "external_traffic_policy": etp,
                        "load_balancer_source_ranges": source_ranges,
                        "fronted_by_cloud_waf": fronted_by_waf,
                    },
                )
            )


def _audit_hpa_and_autoscaler(cfg: Dict[str, Any], findings: List[IngressFinding]) -> None:
    hpas = cfg.get("hpas", [])
    pdbs = {str(p.get("target_workload", "")) for p in cfg.get("pdbs", []) if p.get("min_available", 0) >= 1 or p.get("max_unavailable")}

    for idx, hpa in enumerate(hpas):
        name = str(hpa.get("name", f"hpa[{idx}]"))
        target = str(hpa.get("target_workload", name))
        min_rep = int(hpa.get("min_replicas", 0))
        max_rep = int(hpa.get("max_replicas", 0))
        behavior = hpa.get("behavior") or {}

        # ING-010: Unbounded maxReplicas
        if max_rep <= 0 or max_rep > 200:
            findings.append(
                _make_finding(
                    "ING-010",
                    f"hpa.{name}",
                    f"HPA '{name}' has unsafe maxReplicas={max_rep} (must be bounded in 1..200 for Economic-DoS defense).",
                    {"max_replicas": max_rep},
                )
            )

        # ING-011: Missing scaleUp rate limit policy
        scale_up = behavior.get("scale_up") or {}
        if not scale_up.get("policies"):
            findings.append(
                _make_finding(
                    "ING-011",
                    f"hpa.{name}.scale_up",
                    f"HPA '{name}' lacks behavior.scaleUp rate-limiting policies.",
                    {"scale_up": scale_up},
                )
            )

        # ING-012: Missing or short scaleDown stabilizationWindowSeconds
        scale_down = behavior.get("scale_down") or {}
        sd_window = int(scale_down.get("stabilization_window_seconds", 0))
        if sd_window < 180:
            findings.append(
                _make_finding(
                    "ING-012",
                    f"hpa.{name}.scale_down",
                    f"HPA '{name}' scaleDown stabilizationWindowSeconds={sd_window}s (< 180s thrashing threshold).",
                    {"stabilization_window_seconds": sd_window},
                )
            )

        # ING-014: Missing PDB or minReplicas < 2
        if min_rep < 2 or target not in pdbs:
            findings.append(
                _make_finding(
                    "ING-014",
                    f"hpa.{name}.availability",
                    f"Critical workload '{target}' has minReplicas={min_rep} (< 2) or lacks a PodDisruptionBudget.",
                    {"min_replicas": min_rep, "has_pdb": target in pdbs},
                )
            )

    # ING-013: Deployment CPU/Memory requests and limits
    for idx, dep in enumerate(cfg.get("deployments", [])):
        dname = str(dep.get("name", f"deployment[{idx}]"))
        for cidx, container in enumerate(dep.get("containers", [])):
            cname = str(container.get("name", f"container[{cidx}]"))
            res = container.get("resources") or {}
            req = res.get("requests") or {}
            lim = res.get("limits") or {}
            if not (req.get("cpu") and req.get("memory") and lim.get("cpu") and lim.get("memory")):
                findings.append(
                    _make_finding(
                        "ING-013",
                        f"deployment.{dname}.container.{cname}",
                        f"Container '{cname}' in Deployment '{dname}' lacks complete CPU/memory requests and limits.",
                        {"requests": req, "limits": lim},
                    )
                )

    # ING-015: Cluster Autoscaler / Karpenter NodePool budget cap
    autoscaler = cfg.get("cluster_autoscaler") or {}
    max_nodes = int(autoscaler.get("max_nodes", 0))
    cpu_limit = int(autoscaler.get("max_vcpu_limit", 0))
    if max_nodes <= 0 or max_nodes > 500 or cpu_limit <= 0:
        findings.append(
            _make_finding(
                "ING-015",
                "cluster_autoscaler.nodepool",
                (
                    f"Cluster Autoscaler / Karpenter NodePool lacks hard economic ceilings "
                    f"(max_nodes={max_nodes}, max_vcpu_limit={cpu_limit})."
                ),
                {"max_nodes": max_nodes, "max_vcpu_limit": cpu_limit},
            )
        )


def audit_k8s_ingress_hpa(config: Dict[str, Any]) -> List[IngressFinding]:
    """Run all 15 Kubernetes Ingress, NetworkPolicy, and HPA Economic-DoS checks (ING-001..ING-015)."""
    findings: List[IngressFinding] = []
    _audit_ingresses_and_gateways(config, findings)
    _audit_network_and_loadbalancer(config, findings)
    _audit_hpa_and_autoscaler(config, findings)
    return findings


def should_fail(findings: Sequence[IngressFinding], fail_on: str) -> bool:
    threshold = SEVERITY_ORDER.get(fail_on.upper(), SEVERITY_ORDER["HIGH"])
    return any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)


def build_hardened_reference_k8s_config() -> Dict[str, Any]:
    """Return a compliant zero-finding reference Kubernetes Ingress + HPA bundle."""
    return {
        "mesh_peer_authentication": "STRICT",
        "ingresses": [
            {
                "name": "payments-api-ingress",
                "tls": [{"hosts": ["api.laabe.example"], "secretName": "api-laabe-tls"}],
                "annotations": {
                    "nginx.ingress.kubernetes.io/ssl-redirect": "true",
                    "nginx.ingress.kubernetes.io/force-ssl-redirect": "true",
                    "nginx.ingress.kubernetes.io/hsts": "true",
                    "nginx.ingress.kubernetes.io/backend-protocol": "HTTPS",
                    "nginx.ingress.kubernetes.io/proxy-body-size": "4m",
                },
            }
        ],
        "gateways": [
            {
                "name": "prod-edge-gateway",
                "listeners": [
                    {"protocol": "HTTPS", "port": 443, "certificate_refs": ["api-laabe-tls"]},
                    {"protocol": "HTTP", "port": 80, "https_redirect": True},
                ],
            }
        ],
        "reference_grants": [
            {
                "name": "allow-gw-to-payments-svc",
                "from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "edge-gateway"}],
                "to": [{"group": "", "kind": "Service", "name": "payments-api"}],
            }
        ],
        "network_policies": [
            {
                "name": "default-deny-all",
                "pod_selector": {},
                "policy_types": ["Ingress", "Egress"],
                "ingress": [],
                "egress": [],
            },
            {
                "name": "allow-only-edge-gateway",
                "pod_selector": {"app": "payments-api"},
                "policy_types": ["Ingress"],
                "ingress": [
                    {
                        "from": [
                            {
                                "namespace_selector": {"kubernetes.io/metadata.name": "edge-gateway"},
                                "pod_selector": {"app": "envoy-gateway"},
                            }
                        ]
                    }
                ],
            },
        ],
        "gateway_service": {
            "external_traffic_policy": "Local",
            "fronted_by_cloud_waf": True,
            "load_balancer_source_ranges": ["198.51.100.0/24", "203.0.113.0/24"],
        },
        "hpas": [
            {
                "name": "payments-api-hpa",
                "target_workload": "payments-api",
                "min_replicas": 3,
                "max_replicas": 40,
                "behavior": {
                    "scale_up": {
                        "stabilization_window_seconds": 30,
                        "policies": [{"type": "Percent", "value": 50, "periodSeconds": 60}],
                    },
                    "scale_down": {
                        "stabilization_window_seconds": 300,
                        "policies": [{"type": "Percent", "value": 10, "periodSeconds": 60}],
                    },
                },
            }
        ],
        "pdbs": [{"name": "payments-api-pdb", "target_workload": "payments-api", "min_available": 2}],
        "deployments": [
            {
                "name": "payments-api",
                "containers": [
                    {
                        "name": "api",
                        "resources": {
                            "requests": {"cpu": "500m", "memory": "512Mi"},
                            "limits": {"cpu": "1000m", "memory": "1Gi"},
                        },
                    }
                ],
            }
        ],
        "cluster_autoscaler": {
            "provider": "karpenter",
            "max_nodes": 50,
            "max_vcpu_limit": 400,
        },
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Kubernetes Ingress, NetworkPolicy & HPA Economic-DoS Auditor (ING-001..ING-015)"
    )
    parser.add_argument("--config", type=Path, help="Path to Kubernetes ingress/HPA JSON bundle.")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Exit 2 when any finding >= severity (default: HIGH).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    parser.add_argument(
        "--cost-model",
        action="store_true",
        help="Run HPA/Cluster Autoscaler Denial-of-Wallet cost simulation.",
    )
    parser.add_argument("--baseline-rps", type=float, default=200.0)
    parser.add_argument("--attack-rps", type=float, default=4000.0)
    parser.add_argument("--pod-capacity-rps", type=float, default=100.0)
    parser.add_argument("--min-replicas", type=int, default=3)
    parser.add_argument("--max-replicas", type=int, default=50)
    parser.add_argument("--pod-cpu", type=float, default=0.5)
    parser.add_argument("--node-cpu", type=float, default=8.0)
    parser.add_argument("--node-hourly-usd", type=float, default=0.38)
    parser.add_argument("--cluster-max-nodes", type=int, default=30)
    parser.add_argument("--attack-hours", type=float, default=24.0)
    args = parser.parse_args(argv)

    if args.cost_model:
        report = model_hpa_burst_cost(
            baseline_rps=args.baseline_rps,
            attack_rps=args.attack_rps,
            pod_capacity_rps=args.pod_capacity_rps,
            min_replicas=args.min_replicas,
            max_replicas=args.max_replicas,
            pod_cpu_cores=args.pod_cpu,
            node_allocatable_cpu_cores=args.node_cpu,
            node_hourly_usd=args.node_hourly_usd,
            cluster_max_nodes=args.cluster_max_nodes,
            attack_duration_hours=args.attack_hours,
        )
        print(json.dumps(report.to_dict(), indent=2))
        return 2 if report.economic_dos_risk in ("HIGH", "CRITICAL") else 0

    if not args.config:
        parser.error("--config is required unless --cost-model is set.")

    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    findings = audit_k8s_ingress_hpa(cfg)

    if args.json:
        payload = {
            "auditor": "k8s_ingress_hpa_resilience_auditor",
            "rules_evaluated": len(RULE_CATALOG),
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"[ING Auditor] Evaluated {len(RULE_CATALOG)} rules -> {len(findings)} finding(s).")
        for f in findings:
            print(f"  - [{f.severity}] {f.rule_id} ({f.resource}): {f.message}")

    return 2 if should_fail(findings, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
