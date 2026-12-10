#!/usr/bin/env python3
"""
Book162_EN — Zero-Trust Cloud-Native Network & Service-Mesh Auditor
===================================================================
Pure Python 3.11+ standard-library static analyzer implementing 20 deterministic
Zero-Trust network micro-segmentation, service-mesh mTLS, L7 authorization,
egress sovereignty, and east-west lateral movement graph rules
(ZTNET-001 through ZTNET-020).

Zero external dependencies. Air-gapped CI/CD safe.
Companion to LS-87 ($599 700-SKU 100-Seat Enterprise Master Vault Flagship),
tool_167, tool_170, and tool_172.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any

from zt_identity_workload_auditor import SEVERITY_ORDER, parse_structured_documents

__all__ = [
    "NetworkFinding",
    "NETWORK_RULE_CATALOG",
    "analyze_lateral_movement_graph",
    "audit_network_document",
    "audit_network_file",
    "audit_network_path",
]


@dataclasses.dataclass(frozen=True)
class NetworkRuleMeta:
    rule_id: str
    title: str
    severity: str
    pillar: str
    nist_800_207: tuple[str, ...]
    soc2: tuple[str, ...]
    iso27001: tuple[str, ...]
    cis_cloud_native: tuple[str, ...]
    remediation: str


@dataclasses.dataclass(frozen=True)
class NetworkFinding:
    rule_id: str
    title: str
    severity: str
    pillar: str
    file_path: str
    line: int
    resource: str
    message: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        meta = NETWORK_RULE_CATALOG[self.rule_id]
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "pillar": self.pillar,
            "file_path": self.file_path,
            "line": self.line,
            "resource": self.resource,
            "message": self.message,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "compliance": {
                "nist_800_207": list(meta.nist_800_207),
                "soc2": list(meta.soc2),
                "iso27001": list(meta.iso27001),
                "cis_cloud_native": list(meta.cis_cloud_native),
            },
        }


NETWORK_RULE_CATALOG: dict[str, NetworkRuleMeta] = {
    "ZTNET-001": NetworkRuleMeta(
        rule_id="ZTNET-001",
        title="Missing Default-Deny Ingress Kubernetes NetworkPolicy",
        severity="CRITICAL",
        pillar="Network",
        nist_800_207=("T2", "T4", "§3.3-MicroSeg"),
        soc2=("CC6.6", "CC6.7"),
        iso27001=("A.8.20", "A.8.22"),
        cis_cloud_native=("CIS-K8S-5.3.2",),
        remediation=(
            "Deploy a namespace-wide default-deny Ingress NetworkPolicy selecting "
            "podSelector: {} with policyTypes: [Ingress] and zero default allow rules."
        ),
    ),
    "ZTNET-002": NetworkRuleMeta(
        rule_id="ZTNET-002",
        title="Missing Default-Deny Egress Kubernetes NetworkPolicy",
        severity="CRITICAL",
        pillar="Network",
        nist_800_207=("T2", "T4", "§3.3-MicroSeg"),
        soc2=("CC6.6", "CC6.7"),
        iso27001=("A.8.20", "A.8.22"),
        cis_cloud_native=("CIS-K8S-5.3.2",),
        remediation=(
            "Deploy a default-deny Egress NetworkPolicy selecting podSelector: {} "
            "with policyTypes: [Egress] and explicitly allow only approved peers."
        ),
    ),
    "ZTNET-003": NetworkRuleMeta(
        rule_id="ZTNET-003",
        title="Istio / Service-Mesh PeerAuthentication Not Set to STRICT mTLS",
        severity="CRITICAL",
        pillar="Network",
        nist_800_207=("T2", "§3.3-mTLS"),
        soc2=("CC6.6", "CC6.7"),
        iso27001=("A.8.20", "A.8.24"),
        cis_cloud_native=("CIS-K8S-5.3.2",),
        remediation=(
            "Enforce PeerAuthentication spec.mtls.mode: STRICT at mesh-root and "
            "namespace scopes; prohibit PERMISSIVE or DISABLE in production."
        ),
    ),
    "ZTNET-004": NetworkRuleMeta(
        rule_id="ZTNET-004",
        title="TLS Minimum Protocol Version Below TLS 1.3",
        severity="CRITICAL",
        pillar="Data",
        nist_800_207=("T2", "§3.3-Transport"),
        soc2=("CC6.7",),
        iso27001=("A.8.24",),
        cis_cloud_native=("CIS-CLOUD-5.1",),
        remediation=(
            "Enforce minProtocolVersion: TLSV1_3 (TLS 1.3) on all Envoy gateways, "
            "mesh listeners, and ingress controllers."
        ),
    ),
    "ZTNET-005": NetworkRuleMeta(
        rule_id="ZTNET-005",
        title="Weak or Non-AEAD TLS Cipher Suites Permitted",
        severity="HIGH",
        pillar="Data",
        nist_800_207=("T2", "§3.3-Crypto"),
        soc2=("CC6.7",),
        iso27001=("A.8.24",),
        cis_cloud_native=("CIS-CLOUD-5.1",),
        remediation=(
            "Restrict cipher suites strictly to TLS 1.3 AEAD suites (AES-256-GCM, "
            "CHACHA20-POLY1305, AES-128-GCM) and remove CBC/RC4/3DES/RSA-kex."
        ),
    ),
    "ZTNET-006": NetworkRuleMeta(
        rule_id="ZTNET-006",
        title="Mesh AuthorizationPolicy Allows Wildcard Principal or Namespace",
        severity="CRITICAL",
        pillar="Network",
        nist_800_207=("T3", "T4", "§2.1-PEP"),
        soc2=("CC6.1", "CC6.6"),
        iso27001=("A.5.15", "A.8.22"),
        cis_cloud_native=("CIS-K8S-5.3.2",),
        remediation=(
            "Replace wildcard principals/namespaces ('*') with explicit SPIFFE "
            "principals (cluster.local/ns/<ns>/sa/<sa>) on every ALLOW rule."
        ),
    ),
    "ZTNET-007": NetworkRuleMeta(
        rule_id="ZTNET-007",
        title="Mesh AuthorizationPolicy Allows Wildcard HTTP Method or Path",
        severity="HIGH",
        pillar="Network",
        nist_800_207=("T4", "§2.1-L7PEP"),
        soc2=("CC6.1", "CC6.6"),
        iso27001=("A.5.15", "A.8.26"),
        cis_cloud_native=("CIS-K8S-5.3.2",),
        remediation=(
            "Constrain L7 AuthorizationPolicy rules to explicit HTTP methods "
            "(GET/POST) and exact API route prefixes instead of '*' or '/*'."
        ),
    ),
    "ZTNET-008": NetworkRuleMeta(
        rule_id="ZTNET-008",
        title="Unrestricted Outbound Mesh Traffic (ALLOW_ANY) or Missing L7 Egress Gateway",
        severity="CRITICAL",
        pillar="Network",
        nist_800_207=("T2", "T4", "§3.3-Egress"),
        soc2=("CC6.6", "CC6.7"),
        iso27001=("A.8.20", "A.8.22"),
        cis_cloud_native=("CIS-CLOUD-5.2",),
        remediation=(
            "Set meshConfig.outboundTrafficPolicy.mode: REGISTRY_ONLY, eliminate "
            "0.0.0.0/0 egress allow rules, and route all external calls via an L7 Egress Gateway."
        ),
    ),
    "ZTNET-009": NetworkRuleMeta(
        rule_id="ZTNET-009",
        title="Missing DNS Exfiltration Control or Unrestricted FQDN Egress",
        severity="HIGH",
        pillar="Network",
        nist_800_207=("T2", "T5", "§3.3-DNS"),
        soc2=("CC6.6", "CC7.2"),
        iso27001=("A.8.20", "A.8.21"),
        cis_cloud_native=("CIS-K8S-5.3.2",),
        remediation=(
            "Enforce Cilium toFQDNs / CoreDNS RPZ allowlists and block arbitrary "
            "external UDP/TCP port 53 resolvers to prevent DNS tunneling."
        ),
    ),
    "ZTNET-010": NetworkRuleMeta(
        rule_id="ZTNET-010",
        title="East-West Lateral Movement Graph Exposure to Tier-0 Assets",
        severity="CRITICAL",
        pillar="Network",
        nist_800_207=("T1", "T2", "§3.3-Segmentation"),
        soc2=("CC6.6",),
        iso27001=("A.8.22",),
        cis_cloud_native=("CIS-K8S-5.3.2",),
        remediation=(
            "Eliminate flat east-west topology, scope Istio Sidecar egress hosts "
            "away from '*/*', and sever direct unmediated paths from edge/DMZ to Tier-0."
        ),
    ),
    "ZTNET-011": NetworkRuleMeta(
        rule_id="ZTNET-011",
        title="Shadow Ingress or Unauthenticated Admin / Debug Port Exposed",
        severity="CRITICAL",
        pillar="Network",
        nist_800_207=("T1", "T4", "§3.3-Surface"),
        soc2=("CC6.6", "CC6.7"),
        iso27001=("A.8.20", "A.8.26"),
        cis_cloud_native=("CIS-K8S-5.7.1", "CIS-CLOUD-5.2"),
        remediation=(
            "Remove unmanaged shadow ingresses and block public/ClusterIP exposure "
            "of Envoy admin (15000), etcd (2379), Docker (2375), SSH (22), or debug ports."
        ),
    ),
    "ZTNET-012": NetworkRuleMeta(
        rule_id="ZTNET-012",
        title="Multi-Cluster / Multi-Region Trust Bundle Federation Hygiene Failure",
        severity="HIGH",
        pillar="Workloads",
        nist_800_207=("T2", "T5", "§4.2-Federation"),
        soc2=("CC6.1", "CC6.7"),
        iso27001=("A.8.24",),
        cis_cloud_native=("CIS-K8S-4.2.1",),
        remediation=(
            "Use distinct per-domain trust bundles synchronized automatically over "
            "HTTPS SPIFFE trust bundle endpoints with TLS verification enabled."
        ),
    ),
    "ZTNET-013": NetworkRuleMeta(
        rule_id="ZTNET-013",
        title="Missing L7 RequestAuthentication / JWT Claim Binding on API Gateway",
        severity="HIGH",
        pillar="Identity",
        nist_800_207=("T3", "T4", "§3.3-L7Auth"),
        soc2=("CC6.1", "CC6.6"),
        iso27001=("A.8.5", "A.8.26"),
        cis_cloud_native=("CIS-K8S-5.1.1",),
        remediation=(
            "Enforce HTTPS jwksUri in RequestAuthentication and bind verified JWT "
            "requestPrincipals, iss, aud, and tenant claims inside AuthorizationPolicy."
        ),
    ),
    "ZTNET-014": NetworkRuleMeta(
        rule_id="ZTNET-014",
        title="Cleartext Internal Service-to-Service Traffic Enabled",
        severity="HIGH",
        pillar="Data",
        nist_800_207=("T2", "§3.3-Encryption"),
        soc2=("CC6.7",),
        iso27001=("A.8.20", "A.8.24"),
        cis_cloud_native=("CIS-CLOUD-5.1",),
        remediation=(
            "Set DestinationRule trafficPolicy.tls.mode: ISTIO_MUTUAL and prohibit "
            "plaintext HTTP (port 80) internal service channels."
        ),
    ),
    "ZTNET-015": NetworkRuleMeta(
        rule_id="ZTNET-015",
        title="External Edge Gateway Missing WAF, Rate Limiting, or HTTPS Redirect",
        severity="HIGH",
        pillar="Network",
        nist_800_207=("T2", "T5", "§3.3-Edge"),
        soc2=("CC6.6", "CC7.2"),
        iso27001=("A.8.20", "A.8.26"),
        cis_cloud_native=("CIS-CLOUD-5.3",),
        remediation=(
            "Enable edge WAF inspection, per-client rate limiting, and mandatory "
            "HTTP-to-HTTPS 301 redirect on every external Gateway/Ingress."
        ),
    ),
    "ZTNET-016": NetworkRuleMeta(
        rule_id="ZTNET-016",
        title="HostNetwork / HostPort / Privileged Network Capability Bypassing Mesh",
        severity="HIGH",
        pillar="Workloads",
        nist_800_207=("T2", "T4", "§4.1-Isolation"),
        soc2=("CC6.6", "CC6.8"),
        iso27001=("A.8.9", "A.8.22"),
        cis_cloud_native=("CIS-K8S-5.2.4", "CIS-K8S-5.2.5"),
        remediation=(
            "Disable hostNetwork, hostPID, hostPort, and NET_ADMIN/NET_RAW capabilities "
            "so workloads cannot bypass Envoy sidecars or eBPF network policies."
        ),
    ),
    "ZTNET-017": NetworkRuleMeta(
        rule_id="ZTNET-017",
        title="Missing eBPF / L7 Identity-Aware Micro-Segmentation Verification",
        severity="MEDIUM",
        pillar="Network",
        nist_800_207=("T4", "§3.3-eBPF"),
        soc2=("CC6.6",),
        iso27001=("A.8.22",),
        cis_cloud_native=("CIS-K8S-5.3.2",),
        remediation=(
            "Enable kernel-level eBPF identity-aware CNI enforcement (e.g., Cilium) "
            "with L7 protocol visibility for regulated namespaces."
        ),
    ),
    "ZTNET-018": NetworkRuleMeta(
        rule_id="ZTNET-018",
        title="Cloud Instance Metadata Service (IMDSv1 / 169.254.169.254) Reachable",
        severity="HIGH",
        pillar="Network",
        nist_800_207=("T2", "T6", "§4.1-CloudMetadata"),
        soc2=("CC6.1", "CC6.6"),
        iso27001=("A.8.20", "A.8.22"),
        cis_cloud_native=("CIS-CLOUD-5.6",),
        remediation=(
            "Enforce IMDSv2 (http_tokens = required) with hop limit 1 and block "
            "pod egress to 169.254.169.254/32 via CNI/NetworkPolicy."
        ),
    ),
    "ZTNET-019": NetworkRuleMeta(
        rule_id="ZTNET-019",
        title="Missing Mesh L7 Access Logs or Network Flow Telemetry (Hubble / VPC Flow)",
        severity="MEDIUM",
        pillar="Telemetry",
        nist_800_207=("T5", "T7", "§2.1-Telemetry"),
        soc2=("CC7.1", "CC7.2"),
        iso27001=("A.8.15",),
        cis_cloud_native=("CIS-CLOUD-3.9",),
        remediation=(
            "Enable structured Envoy/mesh access logging and eBPF/VPC flow telemetry "
            "streaming into immutable security analytics storage."
        ),
    ),
    "ZTNET-020": NetworkRuleMeta(
        rule_id="ZTNET-020",
        title="Tier-0 Data Plane Exposes Public Storage or Bypasses KMS Private Endpoint",
        severity="HIGH",
        pillar="Data",
        nist_800_207=("T2", "T4", "§4.1-DataPlane"),
        soc2=("CC6.1", "CC6.7"),
        iso27001=("A.8.20", "A.8.24"),
        cis_cloud_native=("CIS-CLOUD-2.1.5",),
        remediation=(
            "Require KMS PrivateLink/VPC endpoints, disable public_network_access "
            "on data stores, and enforce envelope encryption / confidential compute for Tier-0."
        ),
    ),
}

_WEAK_TLS_VERSIONS = {
    "sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1_0", "tls1.0", "1.0",
    "tlsv1.1", "tlsv1_1", "tls1.1", "1.1",
    "tlsv1.2", "tlsv1_2", "tls1.2", "1.2",
}
_WEAK_CIPHER_TOKENS = (
    "cbc", "rc4", "3des", "des", "md5", "sha1", "null", "export", "anon", "tls_rsa_with_",
)
_SHA1_SUFFIX_RE = re.compile(r"(?:_sha$|-sha$)")
_PEP_TOKENS = ("pep", "pdp", "policy", "broker", "authz", "bastion")
_ADMIN_PORTS = {22, 2375, 2376, 2379, 2380, 6443, 9090, 10250, 15000, 15021}
_EDGE_TIERS = {"edge", "dmz", "ingress", "frontend", "public", "gateway", "web"}
_TIER0_TIERS = {"tier0", "tier-0", "vault", "kms", "database", "db", "payments-db", "ledger", "secrets", "ca", "spire-server"}


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    resource: str,
    message: str,
    evidence: str = "",
) -> NetworkFinding:
    meta = NETWORK_RULE_CATALOG[rule_id]
    return NetworkFinding(
        rule_id=rule_id,
        title=meta.title,
        severity=meta.severity,
        pillar=meta.pillar,
        file_path=file_path,
        line=line,
        resource=resource,
        message=message,
        remediation=meta.remediation,
        evidence=evidence,
    )


def analyze_lateral_movement_graph(
    edges: list[tuple[str, str]],
    edge_nodes: set[str] | None = None,
    tier0_nodes: set[str] | None = None,
) -> list[list[str]]:
    """
    Deterministic BFS reachability analyzer detecting unsegmented east-west
    paths from edge/DMZ tiers to Tier-0 crown-jewel assets (direct or <= 2 hops
    without passing through a designated policy-enforced broker/pep node).
    """
    adj: dict[str, list[str]] = collections.defaultdict(list)
    all_nodes: set[str] = set()
    for src, dst in edges:
        s = src.strip().lower()
        d = dst.strip().lower()
        if s and d:
            adj[s].append(d)
            all_nodes.add(s)
            all_nodes.add(d)

    starts = (
        {n.lower() for n in edge_nodes}
        if edge_nodes is not None
        else {
            n
            for n in all_nodes
            if any(tok in n for tok in _EDGE_TIERS)
            and not any(ptok in n for ptok in _PEP_TOKENS)
        }
    )
    targets = (
        {n.lower() for n in tier0_nodes}
        if tier0_nodes is not None
        else {n for n in all_nodes if any(tok in n for tok in _TIER0_TIERS)}
    )

    risky_paths: list[list[str]] = []
    for start in sorted(starts):
        queue: collections.deque[list[str]] = collections.deque([[start]])
        visited: set[str] = {start}
        while queue:
            path = queue.popleft()
            curr = path[-1]
            if curr in targets and len(path) >= 2:
                # Direct edge->tier0 or 2-hop path without a verified PEP/broker node is flagged
                intermediates = path[1:-1]
                has_pep = any(
                    any(k in mid for k in ("pep", "pdp", "policy", "broker", "authz", "bastion"))
                    for mid in intermediates
                )
                if not has_pep:
                    risky_paths.append(path)
                continue
            if len(path) >= 4:
                continue
            for nxt in sorted(adj.get(curr, [])):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(path + [nxt])
    return risky_paths


def _check_tls_settings(
    tls_obj: dict[str, Any],
    file_path: str,
    line: int,
    resource: str,
    findings: list[NetworkFinding],
) -> None:
    min_ver = tls_obj.get(
        "minProtocolVersion",
        tls_obj.get("min_tls_version", tls_obj.get("tls_min_version")),
    )
    if min_ver is not None:
        norm = str(min_ver).strip().lower().replace("-", "_")
        if norm in _WEAK_TLS_VERSIONS:
            findings.append(
                _make_finding(
                    "ZTNET-004",
                    file_path,
                    line,
                    resource,
                    f"TLS minimum protocol version '{min_ver}' is below required TLS 1.3.",
                    evidence=f"minProtocolVersion={min_ver}",
                )
            )
    ciphers = [str(c) for c in _as_list(tls_obj.get("cipherSuites", tls_obj.get("cipher_suites")))]
    weak = [
        c
        for c in ciphers
        if any(tok in c.lower() for tok in _WEAK_CIPHER_TOKENS) or _SHA1_SUFFIX_RE.search(c.lower())
    ]
    if weak:
        findings.append(
            _make_finding(
                "ZTNET-005",
                file_path,
                line,
                resource,
                f"Weak or non-AEAD cipher suites configured: {weak[:4]}.",
                evidence=f"weak_ciphers={weak[:3]}",
            )
        )


def audit_network_document(
    doc: dict[str, Any],
    file_path: str = "<memory>",
    start_line: int = 1,
) -> list[NetworkFinding]:
    """Evaluate a parsed JSON/YAML network/mesh document against ZTNET-001..ZTNET-020."""
    findings: list[NetworkFinding] = []
    if not isinstance(doc, dict):
        return findings

    kind = str(doc.get("kind", doc.get("type", ""))).strip()
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    res_name = str(
        meta.get("name")
        or doc.get("name")
        or doc.get("cluster")
        or kind
        or Path(file_path).name
    )
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}

    # 1. Kubernetes NetworkPolicy / CiliumNetworkPolicy checks (ZTNET-001, 002, 008, 009, 018)
    if kind in ("NetworkPolicy", "CiliumNetworkPolicy"):
        egress_rules = _as_list(spec.get("egress"))
        for er in egress_rules:
            if not isinstance(er, dict):
                continue
            for to_entry in _as_list(er.get("to")):
                if isinstance(to_entry, dict):
                    ipb = to_entry.get("ipBlock")
                    if isinstance(ipb, dict) and str(ipb.get("cidr", "")) in ("0.0.0.0/0", "::/0"):
                        excepts = [str(x) for x in _as_list(ipb.get("except"))]
                        findings.append(
                            _make_finding(
                                "ZTNET-008",
                                file_path,
                                start_line,
                                f"{kind}/{res_name}",
                                "NetworkPolicy allows unrestricted 0.0.0.0/0 egress instead of L7 Egress Gateway allowlist.",
                                evidence=f"cidr={ipb.get('cidr')}",
                            )
                        )
                        if not any("169.254.169.254" in ex for ex in excepts):
                            findings.append(
                                _make_finding(
                                    "ZTNET-018",
                                    file_path,
                                    start_line,
                                    f"{kind}/{res_name}",
                                    "Broad egress ipBlock fails to exclude cloud metadata service 169.254.169.254/32.",
                                    evidence=f"except={excepts}",
                                )
                            )
            ports = _as_list(er.get("ports"))
            has_dns_port = any(
                isinstance(p, dict) and str(p.get("port", "")) == "53" for p in ports
            )
            has_fqdn = bool(er.get("toFQDNs") or er.get("dns_allowlist"))
            if has_dns_port and not has_fqdn and not er.get("to"):
                findings.append(
                    _make_finding(
                        "ZTNET-009",
                        file_path,
                        start_line,
                        f"{kind}/{res_name}",
                        "Unrestricted port 53 DNS egress without destination CoreDNS selector or FQDN allowlist.",
                        evidence="port=53 without restricted destination",
                    )
                )

    # 2. Istio PeerAuthentication (ZTNET-003)
    if kind == "PeerAuthentication":
        mtls = spec.get("mtls") if isinstance(spec.get("mtls"), dict) else {}
        mode = str(mtls.get("mode", "UNSET")).upper()
        if mode != "STRICT":
            findings.append(
                _make_finding(
                    "ZTNET-003",
                    file_path,
                    start_line,
                    f"PeerAuthentication/{res_name}",
                    f"Istio PeerAuthentication mTLS mode is '{mode}' instead of STRICT.",
                    evidence=f"mtls.mode={mode}",
                )
            )

    # 3. Istio AuthorizationPolicy (ZTNET-006, ZTNET-007, ZTNET-013)
    if kind == "AuthorizationPolicy":
        action = str(spec.get("action", "ALLOW")).upper()
        rules = _as_list(spec.get("rules"))
        if action == "ALLOW":
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                from_list = _as_list(rule.get("from"))
                if not from_list:
                    findings.append(
                        _make_finding(
                            "ZTNET-006",
                            file_path,
                            start_line,
                            f"AuthorizationPolicy/{res_name}",
                            "ALLOW AuthorizationPolicy rule omits 'from' source principal constraints.",
                            evidence="from=[]",
                        )
                    )
                for frm in from_list:
                    if not isinstance(frm, dict):
                        continue
                    src = frm.get("source") if isinstance(frm.get("source"), dict) else {}
                    principals = [str(p) for p in _as_list(src.get("principals"))]
                    namespaces = [str(n) for n in _as_list(src.get("namespaces"))]
                    req_principals = [str(rp) for rp in _as_list(src.get("requestPrincipals"))]
                    if "*" in principals or "*" in namespaces:
                        findings.append(
                            _make_finding(
                                "ZTNET-006",
                                file_path,
                                start_line,
                                f"AuthorizationPolicy/{res_name}",
                                f"AuthorizationPolicy allows wildcard principal/namespace (principals={principals}, namespaces={namespaces}).",
                                evidence=f"principals={principals} namespaces={namespaces}",
                            )
                        )
                    if "*" in req_principals and not rule.get("when"):
                        findings.append(
                            _make_finding(
                                "ZTNET-013",
                                file_path,
                                start_line,
                                f"AuthorizationPolicy/{res_name}",
                                "AuthorizationPolicy uses wildcard requestPrincipals '*' without JWT claim 'when' conditions.",
                                evidence="requestPrincipals=['*'] without when",
                            )
                        )
                for to_item in _as_list(rule.get("to")):
                    if not isinstance(to_item, dict):
                        continue
                    op = to_item.get("operation") if isinstance(to_item.get("operation"), dict) else {}
                    methods = [str(m) for m in _as_list(op.get("methods"))]
                    paths = [str(p) for p in _as_list(op.get("paths"))]
                    if "*" in methods or "*" in paths or "/*" in paths:
                        findings.append(
                            _make_finding(
                                "ZTNET-007",
                                file_path,
                                start_line,
                                f"AuthorizationPolicy/{res_name}",
                                f"AuthorizationPolicy allows wildcard HTTP method or path (methods={methods}, paths={paths}).",
                                evidence=f"methods={methods} paths={paths}",
                            )
                        )

    # 4. Istio Gateway / DestinationRule / Sidecar / RequestAuthentication (ZTNET-004, 005, 010, 013, 014, 015)
    if kind == "Gateway":
        for srv in _as_list(spec.get("servers")):
            if not isinstance(srv, dict):
                continue
            tls = srv.get("tls") if isinstance(srv.get("tls"), dict) else {}
            if tls:
                _check_tls_settings(tls, file_path, start_line, f"Gateway/{res_name}", findings)
            port = srv.get("port") if isinstance(srv.get("port"), dict) else {}
            proto = str(port.get("protocol", "")).upper()
            if proto == "HTTP" and not tls.get("httpsRedirect"):
                findings.append(
                    _make_finding(
                        "ZTNET-015",
                        file_path,
                        start_line,
                        f"Gateway/{res_name}",
                        "External Gateway listens on plaintext HTTP without httpsRedirect: true.",
                        evidence=f"protocol={proto} httpsRedirect={tls.get('httpsRedirect')}",
                    )
                )

    if kind == "DestinationRule":
        tp = spec.get("trafficPolicy") if isinstance(spec.get("trafficPolicy"), dict) else {}
        tls = tp.get("tls") if isinstance(tp.get("tls"), dict) else {}
        mode = str(tls.get("mode", "")).upper()
        if mode == "DISABLE":
            findings.append(
                _make_finding(
                    "ZTNET-014",
                    file_path,
                    start_line,
                    f"DestinationRule/{res_name}",
                    "DestinationRule disables TLS (trafficPolicy.tls.mode: DISABLE), allowing cleartext internal traffic.",
                    evidence="tls.mode=DISABLE",
                )
            )
        if tls.get("insecureSkipVerify") is True:
            findings.append(
                _make_finding(
                    "ZTNET-012",
                    file_path,
                    start_line,
                    f"DestinationRule/{res_name}",
                    "DestinationRule sets insecureSkipVerify: true, bypassing certificate trust verification.",
                    evidence="insecureSkipVerify=true",
                )
            )

    if kind == "Sidecar":
        for eg in _as_list(spec.get("egress")):
            if not isinstance(eg, dict):
                continue
            hosts = [str(h) for h in _as_list(eg.get("hosts"))]
            if "*/*" in hosts or "./*" in hosts and "*/*" in hosts:
                findings.append(
                    _make_finding(
                        "ZTNET-010",
                        file_path,
                        start_line,
                        f"Sidecar/{res_name}",
                        "Istio Sidecar egress hosts includes '*/*', permitting unrestricted east-west service discovery.",
                        evidence=f"hosts={hosts[:4]}",
                    )
                )

    if kind == "RequestAuthentication":
        for jr in _as_list(spec.get("jwtRules")):
            if not isinstance(jr, dict):
                continue
            jwks = str(jr.get("jwksUri", ""))
            if jwks and jwks.startswith("http://"):
                findings.append(
                    _make_finding(
                        "ZTNET-013",
                        file_path,
                        start_line,
                        f"RequestAuthentication/{res_name}",
                        f"RequestAuthentication fetches JWKS over insecure HTTP ({jwks}).",
                        evidence=f"jwksUri={jwks}",
                    )
                )

    # 5. Kubernetes Service / Ingress Shadow & Admin Port Exposure (ZTNET-011)
    if kind == "Service":
        svc_type = str(spec.get("type", "ClusterIP"))
        for port_obj in _as_list(spec.get("ports")):
            if not isinstance(port_obj, dict):
                continue
            pnum = port_obj.get("port")
            tport = port_obj.get("targetPort")
            pname = str(port_obj.get("name", "")).lower()
            if (pnum in _ADMIN_PORTS or tport in _ADMIN_PORTS or "admin" in pname or "debug" in pname) and svc_type in (
                "LoadBalancer",
                "NodePort",
                "ExternalName",
            ):
                findings.append(
                    _make_finding(
                        "ZTNET-011",
                        file_path,
                        start_line,
                        f"Service/{res_name}",
                        f"Service ({svc_type}) exposes sensitive admin/debug port {pnum}/{tport} ({pname}).",
                        evidence=f"type={svc_type} port={pnum}",
                    )
                )

    # 6. Kubernetes Workload HostNetwork / HostPort / NET_ADMIN Bypass (ZTNET-016)
    if kind in ("Pod", "Deployment", "StatefulSet", "DaemonSet"):
        if kind == "Pod":
            pod_spec = spec
        else:
            tpl = spec.get("template") if isinstance(spec.get("template"), dict) else {}
            pod_spec = tpl.get("spec") if isinstance(tpl.get("spec"), dict) else {}
        host_net = bool(pod_spec.get("hostNetwork", False))
        host_pid = bool(pod_spec.get("hostPID", False))
        has_host_port = False
        bad_caps: list[str] = []
        for ctr in _as_list(pod_spec.get("containers")):
            if not isinstance(ctr, dict):
                continue
            for p in _as_list(ctr.get("ports")):
                if isinstance(p, dict) and p.get("hostPort"):
                    has_host_port = True
            sc = ctr.get("securityContext") if isinstance(ctr.get("securityContext"), dict) else {}
            caps = sc.get("capabilities") if isinstance(sc.get("capabilities"), dict) else {}
            for cap in _as_list(caps.get("add")):
                if str(cap).upper() in ("NET_ADMIN", "NET_RAW", "SYS_ADMIN", "ALL"):
                    bad_caps.append(str(cap).upper())
        if host_net or host_pid or has_host_port or bad_caps:
            findings.append(
                _make_finding(
                    "ZTNET-016",
                    file_path,
                    start_line,
                    f"{kind}/{res_name}",
                    f"Workload bypasses CNI/mesh isolation (hostNetwork={host_net}, hostPID={host_pid}, hostPort={has_host_port}, caps={bad_caps}).",
                    evidence=f"hostNetwork={host_net} caps={bad_caps}",
                )
            )

    # 7. Declarative Enterprise Network & Mesh Architecture Descriptors (JSON/YAML)
    net_pol = doc.get("network_policies") or doc.get("microsegmentation")
    if isinstance(net_pol, dict):
        if net_pol.get("default_deny_ingress") is False:
            findings.append(
                _make_finding(
                    "ZTNET-001",
                    file_path,
                    start_line,
                    f"{res_name}:network_policies",
                    "Namespace or cluster posture reports default_deny_ingress: false.",
                    evidence="default_deny_ingress=false",
                )
            )
        if net_pol.get("default_deny_egress") is False:
            findings.append(
                _make_finding(
                    "ZTNET-002",
                    file_path,
                    start_line,
                    f"{res_name}:network_policies",
                    "Namespace or cluster posture reports default_deny_egress: false.",
                    evidence="default_deny_egress=false",
                )
            )
        if net_pol.get("ebpf_enforcement") is False or net_pol.get("l7_policy_enforced") is False:
            findings.append(
                _make_finding(
                    "ZTNET-017",
                    file_path,
                    start_line,
                    f"{res_name}:ebpf",
                    "eBPF / L7 identity-aware micro-segmentation enforcement is disabled.",
                    evidence=f"ebpf={net_pol.get('ebpf_enforcement')} l7={net_pol.get('l7_policy_enforced')}",
                )
            )
        if net_pol.get("imds_egress_blocked") is False or str(net_pol.get("imds_http_tokens", "")).lower() == "optional":
            findings.append(
                _make_finding(
                    "ZTNET-018",
                    file_path,
                    start_line,
                    f"{res_name}:imds",
                    "Cloud metadata service (169.254.169.254 / IMDSv1) is reachable by workloads.",
                    evidence=f"imds_egress_blocked={net_pol.get('imds_egress_blocked')}",
                )
            )

    mesh = doc.get("service_mesh") or doc.get("mesh") or doc.get("meshConfig")
    if isinstance(mesh, dict):
        mtls_mode = str(mesh.get("mtls_mode", "STRICT")).upper()
        if mtls_mode in ("PERMISSIVE", "DISABLE", "OFF", "NONE"):
            findings.append(
                _make_finding(
                    "ZTNET-003",
                    file_path,
                    start_line,
                    f"{res_name}:service_mesh",
                    f"Service mesh mTLS mode is '{mtls_mode}' instead of STRICT.",
                    evidence=f"mtls_mode={mtls_mode}",
                )
            )
        _check_tls_settings(mesh, file_path, start_line, f"{res_name}:service_mesh_tls", findings)

        out_pol = mesh.get("outboundTrafficPolicy")
        out_mode = str(
            (out_pol.get("mode") if isinstance(out_pol, dict) else mesh.get("outbound_traffic_policy", "REGISTRY_ONLY"))
        ).upper()
        if out_mode == "ALLOW_ANY" or mesh.get("egress_gateway_enforced") is False:
            findings.append(
                _make_finding(
                    "ZTNET-008",
                    file_path,
                    start_line,
                    f"{res_name}:egress",
                    f"Mesh egress allows arbitrary outbound traffic (mode={out_mode}, egress_gateway_enforced={mesh.get('egress_gateway_enforced')}).",
                    evidence=f"outbound_mode={out_mode}",
                )
            )
        if mesh.get("dns_exfiltration_control") is False or mesh.get("fqdn_allowlist_enforced") is False:
            findings.append(
                _make_finding(
                    "ZTNET-009",
                    file_path,
                    start_line,
                    f"{res_name}:dns",
                    "DNS exfiltration protection or FQDN allowlisting is disabled.",
                    evidence=f"dns_exfiltration_control={mesh.get('dns_exfiltration_control')}",
                )
            )
        if mesh.get("cleartext_internal_traffic") is True:
            findings.append(
                _make_finding(
                    "ZTNET-014",
                    file_path,
                    start_line,
                    f"{res_name}:internal_tls",
                    "Cleartext internal service-to-service traffic is permitted inside the mesh.",
                    evidence="cleartext_internal_traffic=true",
                )
            )
        if mesh.get("mesh_access_logs") is False or mesh.get("flow_logs_enabled") is False:
            findings.append(
                _make_finding(
                    "ZTNET-019",
                    file_path,
                    start_line,
                    f"{res_name}:mesh_telemetry",
                    "Mesh L7 access logs or eBPF/VPC flow telemetry is disabled.",
                    evidence=f"mesh_access_logs={mesh.get('mesh_access_logs')} flow_logs={mesh.get('flow_logs_enabled')}",
                )
            )
        if mesh.get("allow_all_east_west") is True:
            findings.append(
                _make_finding(
                    "ZTNET-010",
                    file_path,
                    start_line,
                    f"{res_name}:east_west",
                    "Flat east-west mesh connectivity (allow_all_east_west: true) enables lateral movement.",
                    evidence="allow_all_east_west=true",
                )
            )

    # 8. East-West Topology Graph Check (ZTNET-010)
    topo = doc.get("topology") or doc.get("east_west_graph")
    if isinstance(topo, dict):
        raw_edges = _as_list(topo.get("edges"))
        edge_pairs: list[tuple[str, str]] = []
        for e in raw_edges:
            if isinstance(e, list) and len(e) == 2:
                edge_pairs.append((str(e[0]), str(e[1])))
            elif isinstance(e, dict) and e.get("from") and e.get("to"):
                edge_pairs.append((str(e["from"]), str(e["to"])))
        risky_paths = analyze_lateral_movement_graph(edge_pairs)
        if risky_paths:
            sample = " -> ".join(risky_paths[0])
            findings.append(
                _make_finding(
                    "ZTNET-010",
                    file_path,
                    start_line,
                    f"{res_name}:east_west_graph",
                    f"East-west lateral movement graph exposes {len(risky_paths)} unmediated path(s) to Tier-0 (e.g., {sample}).",
                    evidence=sample,
                )
            )

    # 9. Edge / Shadow Ingress / API Gateway Controls (ZTNET-011, 013, 015)
    edge = doc.get("edge_gateway") or doc.get("ingress_controls") or doc.get("api_gateway")
    if isinstance(edge, dict):
        _check_tls_settings(edge, file_path, start_line, f"{res_name}:edge_tls", findings)
        if edge.get("shadow_ingress_detected") is True or edge.get("admin_port_unauthenticated") is True:
            findings.append(
                _make_finding(
                    "ZTNET-011",
                    file_path,
                    start_line,
                    f"{res_name}:edge_surface",
                    "Shadow ingress or unauthenticated admin/debug port exposed on edge surface.",
                    evidence=f"shadow={edge.get('shadow_ingress_detected')} admin_unauth={edge.get('admin_port_unauthenticated')}",
                )
            )
        if edge.get("jwt_claim_binding") is False or edge.get("request_auth_enforced") is False:
            findings.append(
                _make_finding(
                    "ZTNET-013",
                    file_path,
                    start_line,
                    f"{res_name}:jwt_binding",
                    "API gateway lacks L7 JWT claim binding or RequestAuthentication verification.",
                    evidence=f"jwt_claim_binding={edge.get('jwt_claim_binding')}",
                )
            )
        if (
            edge.get("waf_enabled") is False
            or edge.get("rate_limit_enabled") is False
            or edge.get("redirect_http_to_https") is False
        ):
            findings.append(
                _make_finding(
                    "ZTNET-015",
                    file_path,
                    start_line,
                    f"{res_name}:edge_defense",
                    "Edge API gateway lacks mandatory WAF, rate limiting, or HTTPS redirect enforcement.",
                    evidence=f"waf={edge.get('waf_enabled')} rate_limit={edge.get('rate_limit_enabled')}",
                )
            )

    # 10. Multi-Cluster Federation Hygiene (ZTNET-012)
    fed = doc.get("federation") or doc.get("multi_cluster_trust")
    if isinstance(fed, dict):
        endpoint = str(fed.get("trust_bundle_endpoint", ""))
        if (
            fed.get("shared_static_root_ca") is True
            or fed.get("trust_bundle_auto_refresh") is False
            or fed.get("insecure_skip_verify") is True
            or (endpoint and endpoint.startswith("http://"))
        ):
            findings.append(
                _make_finding(
                    "ZTNET-012",
                    file_path,
                    start_line,
                    f"{res_name}:federation",
                    "Multi-cluster trust bundle federation uses shared static root CA, HTTP endpoint, or disabled auto-refresh.",
                    evidence=f"shared_root={fed.get('shared_static_root_ca')} endpoint={endpoint}",
                )
            )

    # 11. Tier-0 Data-Plane Private Endpoints & Confidential Compute (ZTNET-020)
    dp = doc.get("data_plane") or doc.get("kms_data_protection")
    if isinstance(dp, dict):
        if (
            dp.get("kms_private_endpoint") is False
            or dp.get("storage_public_network_access") is True
            or dp.get("confidential_compute_required") is False
        ):
            findings.append(
                _make_finding(
                    "ZTNET-020",
                    file_path,
                    start_line,
                    f"{res_name}:data_plane",
                    "Tier-0 data plane permits public storage access or bypasses KMS private endpoint / confidential compute.",
                    evidence=f"kms_private={dp.get('kms_private_endpoint')} public_storage={dp.get('storage_public_network_access')}",
                )
            )

    return findings


def _audit_network_hcl(text: str, file_path: str) -> list[NetworkFinding]:
    """Scan Terraform HCL (.tf) resources for ZTNET violations."""
    findings: list[NetworkFinding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        low = line.lower()
        if re.search(r'http_tokens\s*=\s*"optional"', low):
            findings.append(
                _make_finding(
                    "ZTNET-018",
                    file_path,
                    lineno,
                    Path(file_path).name,
                    "EC2/launch template sets metadata_options http_tokens = 'optional' (IMDSv1 allowed).",
                    evidence=line.strip()[:100],
                )
            )
        if re.search(r'public_network_access_enabled\s*=\s*true', low):
            findings.append(
                _make_finding(
                    "ZTNET-020",
                    file_path,
                    lineno,
                    Path(file_path).name,
                    "Data store Terraform module enables public_network_access_enabled = true.",
                    evidence=line.strip()[:100],
                )
            )
        if re.search(r'ssl_policy\s*=\s*"[^"]*(?:tls-1-0|tls-1-1|tls-1-2|2016-08)[^"]*"', low):
            findings.append(
                _make_finding(
                    "ZTNET-004",
                    file_path,
                    lineno,
                    Path(file_path).name,
                    "Load balancer Terraform ssl_policy permits TLS versions below TLS 1.3.",
                    evidence=line.strip()[:100],
                )
            )
    return findings


def _check_k8s_default_deny_inventory(
    docs: list[tuple[int, dict[str, Any]]],
    file_path: str,
) -> list[NetworkFinding]:
    """
    When a YAML/JSON manifest bundle defines Kubernetes workloads (Pod/Deployment/StatefulSet)
    or Namespaces alongside NetworkPolicies, verify default-deny Ingress (ZTNET-001) and
    Egress (ZTNET-002) coverage per namespace.
    """
    namespaces_with_workloads: dict[str, int] = {}
    has_default_deny_ingress: set[str] = set()
    has_default_deny_egress: set[str] = set()

    for sline, doc in docs:
        kind = str(doc.get("kind", "")).strip()
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        ns = str(meta.get("namespace", "default"))
        if kind == "Namespace":
            ns_name = str(meta.get("name", "default"))
            namespaces_with_workloads.setdefault(ns_name, sline)
        elif kind in ("Pod", "Deployment", "StatefulSet", "DaemonSet"):
            namespaces_with_workloads.setdefault(ns, sline)
        elif kind == "NetworkPolicy":
            spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
            ps = spec.get("podSelector")
            ptypes = {str(t) for t in _as_list(spec.get("policyTypes"))}
            if isinstance(ps, dict) and len(ps) == 0:
                if "Ingress" in ptypes and not spec.get("ingress"):
                    has_default_deny_ingress.add(ns)
                if "Egress" in ptypes and not spec.get("egress"):
                    has_default_deny_egress.add(ns)

    findings: list[NetworkFinding] = []
    # Only enforce namespace inventory check if the file explicitly represents a K8s bundle
    # containing a Namespace resource or a NetworkPolicy alongside workloads.
    has_ns_or_netpol = any(
        str(d.get("kind", "")) in ("Namespace", "NetworkPolicy") for _, d in docs
    )
    if not has_ns_or_netpol:
        return findings

    for ns, sline in sorted(namespaces_with_workloads.items()):
        if ns not in has_default_deny_ingress:
            findings.append(
                _make_finding(
                    "ZTNET-001",
                    file_path,
                    sline,
                    f"Namespace/{ns}",
                    f"Namespace '{ns}' has no default-deny Ingress NetworkPolicy (podSelector: {{}}).",
                    evidence=f"namespace={ns}",
                )
            )
        if ns not in has_default_deny_egress:
            findings.append(
                _make_finding(
                    "ZTNET-002",
                    file_path,
                    sline,
                    f"Namespace/{ns}",
                    f"Namespace '{ns}' has no default-deny Egress NetworkPolicy (podSelector: {{}}).",
                    evidence=f"namespace={ns}",
                )
            )
    return findings


def audit_network_file(path: Path) -> list[NetworkFinding]:
    """Audit a single JSON, YAML, or Terraform HCL file for ZTNET-001..ZTNET-020."""
    try:
        text = path.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return []

    suffix = path.suffix.lower()
    if suffix == ".tf":
        return _audit_network_hcl(text, str(path))

    if suffix in (".json", ".yaml", ".yml"):
        docs = parse_structured_documents(text, str(path))
        findings: list[NetworkFinding] = []
        for sline, doc in docs:
            findings.extend(audit_network_document(doc, str(path), sline))
        findings.extend(_check_k8s_default_deny_inventory(docs, str(path)))
        return findings
    return []


def audit_network_path(target: str | Path) -> list[NetworkFinding]:
    """Recursively audit a file or directory for ZTNET-001..ZTNET-020."""
    p = Path(target)
    if not p.exists():
        raise FileNotFoundError(f"Target path not found: {p}")
    if p.is_file():
        return audit_network_file(p)

    findings: list[NetworkFinding] = []
    supported = {".json", ".yaml", ".yml", ".tf"}
    for child in sorted(p.rglob("*")):
        if child.is_file() and child.suffix.lower() in supported:
            findings.extend(audit_network_file(child))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Book162_EN Zero-Trust Cloud-Native Network & Service-Mesh Auditor (ZTNET-001..ZTNET-020)"
    )
    parser.add_argument("target", help="Target file or directory to audit")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL", "NONE"],
        default="HIGH",
        help="Fail-closed severity threshold (default: HIGH)",
    )
    args = parser.parse_args(argv)

    try:
        findings = audit_network_path(args.target)
    except (FileNotFoundError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(
            json.dumps(
                {
                    "auditor": "zt_network_mesh_auditor",
                    "rules_supported": len(NETWORK_RULE_CATALOG),
                    "finding_count": len(findings),
                    "findings": [f.to_dict() for f in findings],
                },
                indent=2,
            )
        )
    else:
        print(f"[ZTNET] Scanned {args.target}: {len(findings)} finding(s)")
        for f in findings:
            print(f"  [{f.severity}] {f.rule_id} ({f.file_path}:{f.line}) {f.resource} - {f.message}")

    if args.fail_on != "NONE":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
