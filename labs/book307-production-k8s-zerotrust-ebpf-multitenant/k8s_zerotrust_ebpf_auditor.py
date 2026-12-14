#!/usr/bin/env python3
"""
Book307 (Lab #106): Production Kubernetes Zero-Trust Networking, eBPF & Multi-Tenant Isolation Auditor.
Zero-dependency Python 3.11+ static configuration auditor (18 rules: KZN001-KZN018) with OASIS SARIF 2.1.0 export.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

RULES: dict[str, dict[str, str]] = {
    "KZN001": {
        "name": "MissingDefaultDenyNetworkPolicy",
        "severity": "error",
        "category": "NetworkPolicy",
        "description": "Every tenant namespace must enforce both ingress and egress default-deny NetworkPolicies.",
        "remediation": "Set default_deny_ingress = true and default_deny_egress = true for every namespace.",
    },
    "KZN002": {
        "name": "MissingEbpfCniDataplane",
        "severity": "error",
        "category": "eBPF",
        "description": "Zero-trust clusters should run an identity-aware eBPF CNI (e.g., Cilium) with kube-proxy replacement.",
        "remediation": "Set cni_dataplane = \"cilium-ebpf\" and kube_proxy_replacement = true.",
    },
    "KZN003": {
        "name": "UnencryptedNodeToNodeTraffic",
        "severity": "error",
        "category": "Encryption",
        "description": "Cross-node pod traffic must use transparent eBPF WireGuard or IPsec encryption.",
        "remediation": "Set node_encryption_mode = \"wireguard\" or \"ipsec\".",
    },
    "KZN004": {
        "name": "PermissiveServiceMeshMtls",
        "severity": "error",
        "category": "mTLS",
        "description": "Workload-to-workload mTLS must enforce STRICT mode with SPIFFE identity verification.",
        "remediation": "Set mtls_mode = \"STRICT\" and spiffe_identity_enforcement = true.",
    },
    "KZN005": {
        "name": "UnrestrictedCloudMetadataEgress",
        "severity": "error",
        "category": "Egress",
        "description": "Pod egress to cloud metadata CIDR 169.254.169.254/32 and 169.254.170.2/32 must be explicitly blocked.",
        "remediation": "Set block_cloud_imds_egress = true and deny 169.254.169.254/32 in ClusterwideCiliumNetworkPolicy.",
    },
    "KZN006": {
        "name": "WildcardEgressCidrAllowed",
        "severity": "error",
        "category": "Egress",
        "description": "Wildcard 0.0.0.0/0 egress rules bypass zero-trust exfiltration boundaries.",
        "remediation": "Set allow_wildcard_egress = false and replace 0.0.0.0/0 with explicit FQDN or CIDR allowlists.",
    },
    "KZN007": {
        "name": "UnfilteredDnsEgress",
        "severity": "warning",
        "category": "DNS",
        "description": "DNS egress must be restricted to kube-dns/CoreDNS with L7 DNS visibility and domain allowlists.",
        "remediation": "Set dns_l7_proxy_enforcement = true and restrict UDP/TCP 53 to cluster DNS endpoints.",
    },
    "KZN008": {
        "name": "HostNetworkOrHostPortEnabled",
        "severity": "error",
        "category": "HostIsolation",
        "description": "Tenant workloads must never share hostNetwork, hostPID, hostIPC, or bind hostPort.",
        "remediation": "Set allow_host_network = false and allow_host_port = false.",
    },
    "KZN009": {
        "name": "WeakPodSecurityStandard",
        "severity": "error",
        "category": "MultiTenant",
        "description": "Tenant namespaces must enforce the Kubernetes Pod Security Standards 'restricted' profile.",
        "remediation": "Set pod_security_enforce = \"restricted\".",
    },
    "KZN010": {
        "name": "MissingTenantResourceQuota",
        "severity": "warning",
        "category": "MultiTenant",
        "description": "Multi-tenant namespaces require ResourceQuota and LimitRange to prevent noisy-neighbor DoS.",
        "remediation": "Set tenant_resource_quota_enabled = true and tenant_limit_range_enabled = true.",
    },
    "KZN011": {
        "name": "SharedIngressHostOverlapAllowed",
        "severity": "error",
        "category": "Gateway",
        "description": "Ingress and Gateway API routes must enforce unique tenant hostnames and TLS termination isolation.",
        "remediation": "Set strict_tenant_gateway_host_isolation = true and allow_cross_namespace_backend_ref = false.",
    },
    "KZN012": {
        "name": "MissingL7PolicyInspection",
        "severity": "warning",
        "category": "eBPF",
        "description": "Sensitive internal APIs require L7 HTTP/gRPC method and path enforcement in addition to L3/L4.",
        "remediation": "Set l7_policy_enforcement = true.",
    },
    "KZN013": {
        "name": "DisabledEbpfRuntimeTelemetry",
        "severity": "warning",
        "category": "Observability",
        "description": "eBPF network flow logs (Hubble) and kernel security tracing (Tetragon) must be active.",
        "remediation": "Set hubble_flow_logging = true and tetragon_runtime_enforcement = true.",
    },
    "KZN014": {
        "name": "UnrestrictedBpfSyscallAccess",
        "severity": "error",
        "category": "KernelSecurity",
        "description": "Tenant containers must drop CAP_BPF, CAP_NET_ADMIN, and CAP_SYS_ADMIN via Seccomp/PodSecurity.",
        "remediation": "Set block_tenant_bpf_and_net_admin_caps = true.",
    },
    "KZN015": {
        "name": "NodePortServicesPermitted",
        "severity": "warning",
        "category": "Exposure",
        "description": "Exposing NodePort services on multi-tenant nodes widens lateral and perimeter attack surface.",
        "remediation": "Set allow_nodeport_services = false.",
    },
    "KZN016": {
        "name": "UnencryptedEtcdOrMissingApiAudit",
        "severity": "error",
        "category": "ControlPlane",
        "description": "Control plane must enable KMS encryption at rest for Secrets and structured API audit logging.",
        "remediation": "Set etcd_kms_encryption = true and apiserver_audit_logging = true.",
    },
    "KZN017": {
        "name": "ExcessiveMtlsCertificateTtl",
        "severity": "warning",
        "category": "mTLS",
        "description": "Short-lived workload mTLS SVID certificates should rotate within <= 24 hours (86400s).",
        "remediation": "Set svid_ttl_seconds <= 86400 (recommended: 3600).",
    },
    "KZN018": {
        "name": "DefaultServiceAccountTokenAutomount",
        "severity": "error",
        "category": "Identity",
        "description": "Namespaces must disable default ServiceAccount token automounting to stop API credential theft.",
        "remediation": "Set automount_default_sa_token = false and require dedicated bound projected tokens.",
    },
}

SEVERITY_PENALTY = {"error": 12, "warning": 5, "note": 2}


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    category: str
    message: str
    line: int
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "message": self.message,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


def parse_kv_config(raw_text: str) -> tuple[dict[str, tuple[str, int]], list[str]]:
    kv: dict[str, tuple[str, int]] = {}
    lines = raw_text.splitlines()
    for idx, line in enumerate(lines, 1):
        stripped = line.split("#", 1)[0].strip()
        if not stripped or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        k = key.strip().lower()
        v = val.strip().strip('"').strip("'")
        kv[k] = (v, idx)
    return kv, lines


def _is_true(kv: dict[str, tuple[str, int]], key: str) -> tuple[bool, int]:
    if key not in kv:
        return False, 1
    val, ln = kv[key]
    return val.lower() in ("true", "1", "yes", "on"), ln


def _is_false(kv: dict[str, tuple[str, int]], key: str) -> tuple[bool, int]:
    if key not in kv:
        return False, 1
    val, ln = kv[key]
    return val.lower() in ("false", "0", "no", "off"), ln


def hardened_reference_config() -> str:
    return "\n".join(
        [
            "# Production Kubernetes Zero-Trust Networking, eBPF & Multi-Tenant Reference Config (2027)",
            'cni_dataplane = "cilium-ebpf"',
            "kube_proxy_replacement = true",
            "default_deny_ingress = true",
            "default_deny_egress = true",
            'node_encryption_mode = "wireguard"',
            'mtls_mode = "STRICT"',
            "spiffe_identity_enforcement = true",
            "svid_ttl_seconds = 3600",
            "block_cloud_imds_egress = true",
            "allow_wildcard_egress = false",
            "dns_l7_proxy_enforcement = true",
            "allow_host_network = false",
            "allow_host_port = false",
            'pod_security_enforce = "restricted"',
            "tenant_resource_quota_enabled = true",
            "tenant_limit_range_enabled = true",
            "strict_tenant_gateway_host_isolation = true",
            "allow_cross_namespace_backend_ref = false",
            "l7_policy_enforcement = true",
            "hubble_flow_logging = true",
            "tetragon_runtime_enforcement = true",
            "block_tenant_bpf_and_net_admin_caps = true",
            "allow_nodeport_services = false",
            "etcd_kms_encryption = true",
            "apiserver_audit_logging = true",
            "automount_default_sa_token = false",
        ]
    ) + "\n"


def audit_k8s_zerotrust_config(raw_text: str, source_name: str = "cluster/zerotrust_network.toml") -> list[AuditFinding]:
    kv, lines = parse_kv_config(raw_text)
    findings: list[AuditFinding] = []

    def add(rule_id: str, msg: str, line: int, evidence: str) -> None:
        r = RULES[rule_id]
        findings.append(
            AuditFinding(
                rule_id=rule_id,
                severity=r["severity"],
                category=r["category"],
                message=msg,
                line=max(1, line),
                evidence=evidence[:160],
                remediation=r["remediation"],
            )
        )

    # KZN001
    ing_ok, ln_i = _is_true(kv, "default_deny_ingress")
    egr_ok, ln_e = _is_true(kv, "default_deny_egress")
    if not (ing_ok and egr_ok):
        add("KZN001", "Namespace default-deny ingress/egress NetworkPolicy is not fully enforced.", min(ln_i, ln_e), f"ingress={ing_ok}, egress={egr_ok}")

    # KZN002
    cni_val, cni_ln = kv.get("cni_dataplane", ("", 1))
    kpr_ok, kpr_ln = _is_true(kv, "kube_proxy_replacement")
    if cni_val.lower() not in ("cilium-ebpf", "calico-ebpf", "ebpf") or not kpr_ok:
        add("KZN002", "Identity-aware eBPF CNI dataplane or kube-proxy replacement is missing.", cni_ln if cni_val else kpr_ln, f"cni={cni_val or 'unset'}, kpr={kpr_ok}")

    # KZN003
    enc_val, enc_ln = kv.get("node_encryption_mode", ("none", 1))
    if enc_val.lower() not in ("wireguard", "ipsec"):
        add("KZN003", "Node-to-node transparent encryption (WireGuard/IPsec) is disabled.", enc_ln, f"node_encryption_mode={enc_val}")

    # KZN004
    mtls_val, mtls_ln = kv.get("mtls_mode", ("PERMISSIVE", 1))
    spiffe_ok, spiffe_ln = _is_true(kv, "spiffe_identity_enforcement")
    if mtls_val.upper() != "STRICT" or not spiffe_ok:
        add("KZN004", "Workload mTLS must be STRICT with SPIFFE identity verification enabled.", mtls_ln if mtls_val.upper() != "STRICT" else spiffe_ln, f"mtls={mtls_val}, spiffe={spiffe_ok}")

    # KZN005
    imds_ok, imds_ln = _is_true(kv, "block_cloud_imds_egress")
    if not imds_ok or re.search(r"allow_cidr\s*=\s*.*169\.254\.169\.254", raw_text):
        add("KZN005", "Cloud metadata endpoint 169.254.169.254/32 egress is not blocked.", imds_ln, f"block_cloud_imds_egress={imds_ok}")

    # KZN006
    wc_false, wc_ln = _is_false(kv, "allow_wildcard_egress")
    has_raw_wc = bool(re.search(r"egress_cidr\s*=\s*[\"']?0\.0\.0\.0/0", raw_text))
    if not wc_false or has_raw_wc:
        add("KZN006", "Wildcard 0.0.0.0/0 egress is permitted, bypassing egress zero-trust controls.", wc_ln, f"allow_wildcard_egress_false={wc_false}, raw_0_0_0_0={has_raw_wc}")

    # KZN007
    dns_ok, dns_ln = _is_true(kv, "dns_l7_proxy_enforcement")
    if not dns_ok:
        add("KZN007", "L7 DNS proxy enforcement and domain allowlisting are disabled.", dns_ln, "dns_l7_proxy_enforcement!=true")

    # KZN008
    hn_false, hn_ln = _is_false(kv, "allow_host_network")
    hp_false, hp_ln = _is_false(kv, "allow_host_port")
    if not (hn_false and hp_false):
        add("KZN008", "Tenant pods are permitted to bind hostNetwork or hostPort.", min(hn_ln, hp_ln), f"allow_host_network_false={hn_false}, allow_host_port_false={hp_false}")

    # KZN009
    pss_val, pss_ln = kv.get("pod_security_enforce", ("privileged", 1))
    if pss_val.lower() != "restricted":
        add("KZN009", "Namespace Pod Security Standard must enforce 'restricted'.", pss_ln, f"pod_security_enforce={pss_val}")

    # KZN010
    rq_ok, rq_ln = _is_true(kv, "tenant_resource_quota_enabled")
    lr_ok, lr_ln = _is_true(kv, "tenant_limit_range_enabled")
    if not (rq_ok and lr_ok):
        add("KZN010", "Tenant ResourceQuota or LimitRange isolation is disabled.", min(rq_ln, lr_ln), f"quota={rq_ok}, limit_range={lr_ok}")

    # KZN011
    gw_ok, gw_ln = _is_true(kv, "strict_tenant_gateway_host_isolation")
    xref_false, xref_ln = _is_false(kv, "allow_cross_namespace_backend_ref")
    if not (gw_ok and xref_false):
        add("KZN011", "Gateway/Ingress hostname isolation or cross-namespace backend protection is weak.", min(gw_ln, xref_ln), f"gw_isolation={gw_ok}, cross_ns_false={xref_false}")

    # KZN012
    l7_ok, l7_ln = _is_true(kv, "l7_policy_enforcement")
    if not l7_ok:
        add("KZN012", "L7 HTTP/gRPC policy enforcement is disabled on internal zero-trust boundaries.", l7_ln, "l7_policy_enforcement!=true")

    # KZN013
    hub_ok, hub_ln = _is_true(kv, "hubble_flow_logging")
    tet_ok, tet_ln = _is_true(kv, "tetragon_runtime_enforcement")
    if not (hub_ok and tet_ok):
        add("KZN013", "eBPF flow logging (Hubble) or kernel tracing (Tetragon) is disabled.", min(hub_ln, tet_ln), f"hubble={hub_ok}, tetragon={tet_ok}")

    # KZN014
    bpf_ok, bpf_ln = _is_true(kv, "block_tenant_bpf_and_net_admin_caps")
    if not bpf_ok:
        add("KZN014", "Tenant workloads are not blocked from acquiring CAP_BPF/CAP_NET_ADMIN/CAP_SYS_ADMIN.", bpf_ln, "block_tenant_bpf_and_net_admin_caps!=true")

    # KZN015
    np_false, np_ln = _is_false(kv, "allow_nodeport_services")
    if not np_false:
        add("KZN015", "NodePort services are allowed on multi-tenant cluster nodes.", np_ln, "allow_nodeport_services!=false")

    # KZN016
    etcd_ok, etcd_ln = _is_true(kv, "etcd_kms_encryption")
    api_ok, api_ln = _is_true(kv, "apiserver_audit_logging")
    if not (etcd_ok and api_ok):
        add("KZN016", "etcd KMS secret encryption or API server audit logging is disabled.", min(etcd_ln, api_ln), f"etcd_kms={etcd_ok}, api_audit={api_ok}")

    # KZN017
    ttl_raw, ttl_ln = kv.get("svid_ttl_seconds", ("999999", 1))
    try:
        ttl_val = int(ttl_raw)
    except ValueError:
        ttl_val = 999999
    if ttl_val <= 0 or ttl_val > 86400:
        add("KZN017", "Workload mTLS SVID TTL exceeds 24 hours (86400s) or is invalid.", ttl_ln, f"svid_ttl_seconds={ttl_raw}")

    # KZN018
    sa_false, sa_ln = _is_false(kv, "automount_default_sa_token")
    if not sa_false:
        add("KZN018", "Default ServiceAccount token automount is not disabled.", sa_ln, "automount_default_sa_token!=false")

    findings.sort(key=lambda f: (f.rule_id, f.line))
    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    error_count = sum(1 for f in findings if f.severity == "error")
    warning_count = sum(1 for f in findings if f.severity == "warning")
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 2) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 95 and error_count == 0:
        grade = "A"
    elif score >= 85 and error_count == 0:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return {
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "error_count": error_count,
        "warning_count": warning_count,
        "release_blocked": error_count > 0,
    }


def export_sarif_210(findings: list[AuditFinding], artifact_uri: str = "cluster/zerotrust_network.toml") -> dict[str, Any]:
    rules_meta = []
    for rid, rinfo in sorted(RULES.items()):
        rules_meta.append(
            {
                "id": rid,
                "name": rinfo["name"],
                "shortDescription": {"text": rinfo["description"]},
                "defaultConfiguration": {"level": rinfo["severity"]},
                "properties": {"category": rinfo["category"], "remediation": rinfo["remediation"]},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity,
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "properties": {"category": f.category, "evidence": f.evidence},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeK8sZeroTrustEbpfAuditor",
                        "version": "2.22.0",
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }


if __name__ == "__main__":
    ref = hardened_reference_config()
    f_list = audit_k8s_zerotrust_config(ref)
    print(json.dumps({"scorecard": compute_readiness_score(f_list), "sarif_version": export_sarif_210(f_list)["version"]}, indent=2))
