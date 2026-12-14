#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Trust Service Mesh, mTLS & SPIFFE/SPIRE Identity Auditor (Lab #120 / Book 335 / LS-216)
18 Deterministic Rules (ZSM001-ZSM018) + Native OASIS SARIF 2.1.0 Export.
Pure Python 3.11+ standard library only. Zero third-party dependencies, zero network calls.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from typing import Any, Dict, List, Tuple

from mesh_authz_policy_and_identity_ledger import contains_sensitive_material
from spiffe_svid_and_trust_bundle_engine import ALLOWED_KEY_ALGS, is_valid_spiffe_id

TOOL_NAME = "Laabe Studio Zero-Trust Service Mesh & SPIFFE/SPIRE Auditor"
TOOL_VERSION = "2.29.0"

RULES_CATALOG: Dict[str, Dict[str, Any]] = {
    "ZSM001": {
        "name": "StrictMtlsRequired",
        "severity": "CRITICAL",
        "weight": 12,
        "cwe": "CWE-319",
        "summary": "Production service mesh namespaces must enforce STRICT mTLS (PERMISSIVE/DISABLE forbidden).",
        "remediation": "Set PeerAuthentication mtls.mode to STRICT mesh-wide and across every workload namespace.",
    },
    "ZSM002": {
        "name": "CanonicalSpiffeIdGrammar",
        "severity": "HIGH",
        "weight": 8,
        "cwe": "CWE-287",
        "summary": "All workload identities must conform to strict spiffe://<trust-domain>/<workload-path> syntax.",
        "remediation": "Normalize SPIFFE IDs to lowercase trust domains with non-empty, wildcard-free workload paths.",
    },
    "ZSM003": {
        "name": "ShortLivedX509SvidTtl",
        "severity": "CRITICAL",
        "weight": 10,
        "cwe": "CWE-298",
        "summary": "X.509-SVID TTL must not exceed 3600s (1h) for strict zero-trust rotation (hard ceiling <= 86400s).",
        "remediation": "Configure SPIRE server default_x509_svid_ttl <= 3600s and automatic renewal at 50% TTL.",
    },
    "ZSM004": {
        "name": "JwtSvidAudienceAndTtl",
        "severity": "CRITICAL",
        "weight": 9,
        "cwe": "CWE-345",
        "summary": "JWT-SVIDs must pin explicit non-wildcard audiences and enforce TTL <= 300s (5 minutes).",
        "remediation": "Require explicit service-scoped audiences and cap default_jwt_svid_ttl at <= 300s.",
    },
    "ZSM005": {
        "name": "StrongCryptoAndTlsFloor",
        "severity": "CRITICAL",
        "weight": 10,
        "cwe": "CWE-327",
        "summary": "Mesh mTLS must require TLSv1.3 (or hardened TLSv1.2 AEAD) and strong ECDSA/Ed25519/RSA>=2048 keys.",
        "remediation": "Disable TLS 1.0/1.1, SHA-1, and RSA<2048; standardize on TLSv1.3 with ECDSA-P256 or Ed25519.",
    },
    "ZSM006": {
        "name": "UpstreamCaAndIntermediateRotation",
        "severity": "HIGH",
        "weight": 8,
        "cwe": "CWE-295",
        "summary": "SPIRE server must chain to an upstream KMS/Vault/HSM CA with intermediate CA TTL <= 168h (7d).",
        "remediation": "Configure UpstreamAuthority (aws_pca, gcp_cas, vault, or HSM) and cap ca_ttl <= 168h.",
    },
    "ZSM007": {
        "name": "CryptographicNodeAndWorkloadAttestation",
        "severity": "CRITICAL",
        "weight": 10,
        "cwe": "CWE-290",
        "summary": "Node & workload attestation must use cryptographic platform attestors (ban reusable join_token/IP-only).",
        "remediation": "Use k8s_psat, aws_iid, gcp_iit, azure_msi, or tpm_devid with k8s:ns + k8s:sa selectors.",
    },
    "ZSM008": {
        "name": "DefaultDenyL7AuthorizationPolicy",
        "severity": "CRITICAL",
        "weight": 10,
        "cwe": "CWE-284",
        "summary": "Mesh authorization must enforce default-deny and explicit SPIFFE principal allowlists (ban wildcard *).",
        "remediation": "Deploy mesh-wide allow-nothing AuthorizationPolicy and explicit SPIFFE principal rules.",
    },
    "ZSM009": {
        "name": "TrustDomainFederationBundleHygiene",
        "severity": "HIGH",
        "weight": 7,
        "cwe": "CWE-346",
        "summary": "Federated trust bundles must use HTTPS endpoints, <=300s refresh, and explicit domain allowlists.",
        "remediation": "Pin federated trust domains via HTTPS SPIFFE bundle endpoints with refresh_hint <= 300s.",
    },
    "ZSM010": {
        "name": "EgressRegistryOnlyIsolation",
        "severity": "HIGH",
        "weight": 7,
        "cwe": "CWE-918",
        "summary": "Service mesh outbound traffic policy must be REGISTRY_ONLY (ban ALLOW_ANY egress bypass).",
        "remediation": "Set meshConfig.outboundTrafficPolicy.mode to REGISTRY_ONLY and declare explicit ServiceEntries.",
    },
    "ZSM011": {
        "name": "WorkloadApiUdsSocketHardening",
        "severity": "HIGH",
        "weight": 7,
        "cwe": "CWE-732",
        "summary": "SPIRE Workload API socket must use spiffe-csi-driver read-only mounts and non-privileged workloads.",
        "remediation": "Mount SPIFFE Workload API via csi.spiffe.io readOnly=true; forbid 0666 hostPath and privileged pods.",
    },
    "ZSM012": {
        "name": "EmergencyBundleRotationReadiness",
        "severity": "MEDIUM",
        "weight": 5,
        "cwe": "CWE-299",
        "summary": "Emergency CA compromise containment must support dual-key overlap and bundle propagation <= 300s.",
        "remediation": "Verify dual-key trust-bundle overlap and automated emergency bundle propagation under 5 minutes.",
    },
    "ZSM013": {
        "name": "MultiClusterEastWestGatewayMtls",
        "severity": "HIGH",
        "weight": 7,
        "cwe": "CWE-300",
        "summary": "Cross-cluster east-west gateways must enforce AUTO_PASSTHROUGH SNI mTLS with verified peer trust domains.",
        "remediation": "Terminate or passthrough cross-cluster traffic exclusively over mTLS SNI with SPIFFE SAN validation.",
    },
    "ZSM014": {
        "name": "EnvoyAdminAndControlPlaneLockdown",
        "severity": "CRITICAL",
        "weight": 9,
        "cwe": "CWE-668",
        "summary": "Envoy admin API must bind strictly to 127.0.0.1 and control-plane xDS/SDS must require mTLS + RBAC.",
        "remediation": "Bind Envoy admin to 127.0.0.1:15000 only and enforce RBAC/mTLS on istiod and SPIRE server APIs.",
    },
    "ZSM015": {
        "name": "ZeroDiskMemoryBackedSvidHygiene",
        "severity": "HIGH",
        "weight": 7,
        "cwe": "CWE-312",
        "summary": "SVID private keys must remain memory-backed (tmpfs/SDS) and never persist to disk, ConfigMaps, or logs.",
        "remediation": "Deliver X.509-SVIDs strictly via Envoy SDS / tmpfs memory volumes and prohibit disk persistence.",
    },
    "ZSM016": {
        "name": "DualRootOverlapAndClockSkewGuard",
        "severity": "MEDIUM",
        "weight": 5,
        "cwe": "CWE-613",
        "summary": "CA root rotation must maintain overlap >= 2x SVID TTL and NTP clock-skew tolerance <= 30s.",
        "remediation": "Maintain >= 2x SVID TTL overlap during root/intermediate rotation and enforce NTP skew <= 30s.",
    },
    "ZSM017": {
        "name": "ZeroLeakageMtlsTelemetryHygiene",
        "severity": "HIGH",
        "weight": 6,
        "cwe": "CWE-532",
        "summary": "Access logs must record peer_spiffe_id, tls_version, and authz_decision with zero secret/JWT leakage.",
        "remediation": "Emit structured mTLS telemetry fields and scrub Authorization/JWT headers and private key blocks.",
    },
    "ZSM018": {
        "name": "TamperEvidentIdentityAuditLedger",
        "severity": "MEDIUM",
        "weight": 5,
        "cwe": "CWE-778",
        "summary": "Workload identity issuance and mesh authorization events must record to an HMAC-SHA256 audit ledger.",
        "remediation": "Enable HMAC-SHA256 hash-chained identity ledger archiving and verify chain integrity in CI.",
    },
}

TRUSTED_NODE_ATTESTORS = {"k8s_psat", "aws_iid", "gcp_iit", "azure_msi", "tpm_devid", "x509pop"}
TRUSTED_UPSTREAM_CAS = {"aws_pca", "gcp_cas", "vault", "hsm_pkcs11", "cert_manager"}


def build_hardened_mesh_bundle() -> Dict[str, Any]:
    return {
        "mesh_name": "prod-us-east-mesh",
        "trust_domain": "prod.laabe.internal",
        "mtls_mode": "STRICT",
        "namespaces": [
            {"name": "payments", "mtls_mode": "STRICT"},
            {"name": "ledger", "mtls_mode": "STRICT"},
            {"name": "checkout", "mtls_mode": "STRICT"},
        ],
        "workloads": [
            {
                "name": "payments-api",
                "spiffe_id": "spiffe://prod.laabe.internal/ns/payments/sa/payments-api",
                "x509_svid_ttl_sec": 3600,
                "jwt_svid_ttl_sec": 300,
                "jwt_audiences": ["spiffe://prod.laabe.internal/ns/ledger/sa/ledger-svc"],
                "key_algorithm": "ECDSA-P256",
                "min_tls_version": "TLSv1.3",
                "svid_storage": "tmpfs_sds",
                "uds_mount_mode": "csi_readonly",
                "privileged": False,
                "selectors": ["k8s:ns:payments", "k8s:sa:payments-api"],
            },
            {
                "name": "ledger-svc",
                "spiffe_id": "spiffe://prod.laabe.internal/ns/ledger/sa/ledger-svc",
                "x509_svid_ttl_sec": 1800,
                "jwt_svid_ttl_sec": 240,
                "jwt_audiences": ["spiffe://prod.laabe.internal/ns/payments/sa/payments-api"],
                "key_algorithm": "ED25519",
                "min_tls_version": "TLSv1.3",
                "svid_storage": "tmpfs_sds",
                "uds_mount_mode": "csi_readonly",
                "privileged": False,
                "selectors": ["k8s:ns:ledger", "k8s:sa:ledger-svc"],
            },
        ],
        "spire_server": {
            "upstream_authority": "vault",
            "intermediate_ca_ttl_hours": 72,
            "ca_rotation_overlap_sec": 7200,
            "node_attestors": ["k8s_psat", "aws_iid"],
            "allow_reusable_join_tokens": False,
            "emergency_bundle_push_sec": 120,
            "dual_key_rotation_enabled": True,
            "max_clock_skew_sec": 15,
        },
        "authorization_policies": {
            "default_deny": True,
            "rules": [
                {
                    "name": "allow-payments-to-ledger",
                    "action": "ALLOW",
                    "dest_spiffe_id": "spiffe://prod.laabe.internal/ns/ledger/sa/ledger-svc",
                    "principals": ["spiffe://prod.laabe.internal/ns/payments/sa/payments-api"],
                    "methods": ["POST", "GET"],
                    "paths": ["/v1/entries"],
                }
            ],
        },
        "federation": {
            "wildcard_federation": False,
            "peers": [
                {
                    "trust_domain": "partner-eu.laabe.internal",
                    "bundle_endpoint": "https://spire-eu.laabe.internal:8443/bundle",
                    "refresh_interval_sec": 180,
                    "pinned_root": True,
                }
            ],
        },
        "egress": {
            "outbound_traffic_policy": "REGISTRY_ONLY",
            "service_entries": ["api.stripe.com", "kms.us-east-1.amazonaws.com"],
        },
        "east_west_gateway": {
            "enabled": True,
            "tls_mode": "AUTO_PASSTHROUGH",
            "verify_peer_spiffe_san": True,
            "cleartext_tunnel": False,
        },
        "control_plane": {
            "envoy_admin_bind": "127.0.0.1:15000",
            "xds_mtls_enabled": True,
            "rbac_enforced": True,
        },
        "telemetry": {
            "structured_access_logs": True,
            "required_fields": ["peer_spiffe_id", "tls_version", "cipher_suite", "authz_decision"],
            "sample_log_line": '{"peer_spiffe_id":"spiffe://prod.laabe.internal/ns/payments/sa/payments-api","tls_version":"TLSv1.3","authz_decision":"ALLOW"}',
        },
        "audit_ledger": {
            "enabled": True,
            "hmac_sha256_chained": True,
            "chain_verified": True,
        },
    }


def build_vulnerable_mesh_bundle() -> Dict[str, Any]:
    b = copy.deepcopy(build_hardened_mesh_bundle())
    b["mtls_mode"] = "PERMISSIVE"
    b["namespaces"][0]["mtls_mode"] = "DISABLE"
    b["workloads"][0]["spiffe_id"] = "spiffe://Prod.Laabe.Internal/ns/../payments/*"
    b["workloads"][0]["x509_svid_ttl_sec"] = 2592000
    b["workloads"][0]["jwt_svid_ttl_sec"] = 3600
    b["workloads"][0]["jwt_audiences"] = ["*"]
    b["workloads"][0]["key_algorithm"] = "RSA-1024"
    b["workloads"][0]["min_tls_version"] = "TLSv1.0"
    b["workloads"][0]["svid_storage"] = "host_disk_plain"
    b["workloads"][0]["uds_mount_mode"] = "hostpath_0666"
    b["workloads"][0]["privileged"] = True
    b["workloads"][0]["selectors"] = []
    b["spire_server"]["upstream_authority"] = "self_signed_pod_root"
    b["spire_server"]["intermediate_ca_ttl_hours"] = 2160
    b["spire_server"]["ca_rotation_overlap_sec"] = 60
    b["spire_server"]["node_attestors"] = ["join_token"]
    b["spire_server"]["allow_reusable_join_tokens"] = True
    b["spire_server"]["emergency_bundle_push_sec"] = 1800
    b["spire_server"]["dual_key_rotation_enabled"] = False
    b["spire_server"]["max_clock_skew_sec"] = 300
    b["authorization_policies"]["default_deny"] = False
    b["authorization_policies"]["rules"][0]["principals"] = ["*"]
    b["federation"]["wildcard_federation"] = True
    b["federation"]["peers"][0]["bundle_endpoint"] = "http://spire-eu.laabe.internal/bundle"
    b["federation"]["peers"][0]["refresh_interval_sec"] = 3600
    b["egress"]["outbound_traffic_policy"] = "ALLOW_ANY"
    b["east_west_gateway"]["tls_mode"] = "SIMPLE"
    b["east_west_gateway"]["verify_peer_spiffe_san"] = False
    b["east_west_gateway"]["cleartext_tunnel"] = True
    b["control_plane"]["envoy_admin_bind"] = "0.0.0.0:15000"
    b["control_plane"]["xds_mtls_enabled"] = False
    b["control_plane"]["rbac_enforced"] = False
    b["telemetry"]["structured_access_logs"] = False
    b["telemetry"]["required_fields"] = ["status_code"]
    b["telemetry"]["sample_log_line"] = "-----BEGIN PRIVATE KEY----- leaked_key_material"
    b["audit_ledger"]["enabled"] = False
    b["audit_ledger"]["hmac_sha256_chained"] = False
    b["audit_ledger"]["chain_verified"] = False
    return b


def audit_service_mesh_bundle(bundle: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []

    def add_finding(rule_id: str, resource: str, message: str) -> None:
        meta = RULES_CATALOG[rule_id]
        findings.append({
            "rule_id": rule_id,
            "name": meta["name"],
            "severity": meta["severity"],
            "cwe": meta["cwe"],
            "resource": resource,
            "message": message,
            "remediation": meta["remediation"],
        })

    mesh_name = str(bundle.get("mesh_name", "unnamed-mesh"))
    workloads = bundle.get("workloads", [])
    spire = bundle.get("spire_server", {})
    authz = bundle.get("authorization_policies", {})
    fed = bundle.get("federation", {})
    egress = bundle.get("egress", {})
    ew = bundle.get("east_west_gateway", {})
    cp = bundle.get("control_plane", {})
    tel = bundle.get("telemetry", {})
    ledger = bundle.get("audit_ledger", {})

    # ZSM001: Strict mTLS
    if str(bundle.get("mtls_mode", "")).upper() != "STRICT":
        add_finding("ZSM001", f"mesh/{mesh_name}", f"Mesh-wide mtls_mode is {bundle.get('mtls_mode')!r}; STRICT required.")
    for ns in bundle.get("namespaces", []):
        if str(ns.get("mtls_mode", "")).upper() != "STRICT":
            add_finding("ZSM001", f"namespace/{ns.get('name', 'unknown')}", f"Namespace mtls_mode={ns.get('mtls_mode')!r} allows plaintext fallback.")

    # ZSM002, ZSM003, ZSM004, ZSM005, ZSM011, ZSM015 per workload
    max_svid_ttl_seen = 0
    for w in workloads:
        wname = str(w.get("name", "unknown-workload"))
        res = f"workload/{wname}"
        sid = str(w.get("spiffe_id", ""))
        if not is_valid_spiffe_id(sid, require_workload_path=True):
            add_finding("ZSM002", res, f"Invalid SPIFFE ID syntax: {sid!r}.")
        x_ttl = int(w.get("x509_svid_ttl_sec", 0))
        max_svid_ttl_seen = max(max_svid_ttl_seen, x_ttl)
        if x_ttl <= 0 or x_ttl > 3600:
            add_finding("ZSM003", res, f"X.509-SVID TTL {x_ttl}s violates strict <=3600s rotation ceiling.")
        j_ttl = int(w.get("jwt_svid_ttl_sec", 0))
        auds = w.get("jwt_audiences", [])
        if j_ttl <= 0 or j_ttl > 300 or not auds or any(a == "*" or not str(a).strip() for a in auds):
            add_finding("ZSM004", res, f"JWT-SVID TTL={j_ttl}s or audiences={auds!r} violates <=300s & explicit non-wildcard audience.")
        kalg = str(w.get("key_algorithm", ""))
        tls_v = str(w.get("min_tls_version", ""))
        if kalg not in ALLOWED_KEY_ALGS or tls_v not in ("TLSv1.3", "TLSv1.2"):
            add_finding("ZSM005", res, f"Weak cryptographic floor: key_algorithm={kalg!r}, min_tls_version={tls_v!r}.")
        uds_mode = str(w.get("uds_mount_mode", ""))
        if uds_mode != "csi_readonly" or bool(w.get("privileged", False)):
            add_finding("ZSM011", res, f"Unsafe Workload API UDS/pod posture: uds_mount_mode={uds_mode!r}, privileged={w.get('privileged')}.")
        storage = str(w.get("svid_storage", ""))
        if storage not in ("tmpfs_sds", "memory_sds"):
            add_finding("ZSM015", res, f"SVID private key storage {storage!r} risks disk persistence; require tmpfs_sds.")
        selectors = w.get("selectors", [])
        if not selectors or not any(str(s).startswith("k8s:sa:") or str(s).startswith("unix:uid:") for s in selectors):
            add_finding("ZSM007", res, f"Workload missing cryptographic service-account/UID attestation selectors: {selectors!r}.")

    # ZSM006: Upstream CA & intermediate rotation
    up_ca = str(spire.get("upstream_authority", ""))
    ca_ttl_h = int(spire.get("intermediate_ca_ttl_hours", 0))
    if up_ca not in TRUSTED_UPSTREAM_CAS or ca_ttl_h <= 0 or ca_ttl_h > 168:
        add_finding("ZSM006", "spire-server/ca", f"Upstream CA {up_ca!r} or intermediate TTL {ca_ttl_h}h violates KMS/Vault CA & <=168h cap.")

    # ZSM007: Node attestation
    attestors = set(spire.get("node_attestors", []))
    if not attestors or not attestors.issubset(TRUSTED_NODE_ATTESTORS) or bool(spire.get("allow_reusable_join_tokens", False)):
        add_finding("ZSM007", "spire-server/attestation", f"Weak node attestation: attestors={sorted(attestors)}, reusable_join_tokens={spire.get('allow_reusable_join_tokens')}.")

    # ZSM008: Default-deny L7 AuthorizationPolicy
    if not bool(authz.get("default_deny", False)):
        add_finding("ZSM008", "mesh/authz", "Default-deny mesh AuthorizationPolicy is disabled.")
    for r in authz.get("rules", []):
        if str(r.get("action", "")).upper() == "ALLOW" and ("*" in r.get("principals", []) or not r.get("principals")):
            add_finding("ZSM008", f"authz/{r.get('name', 'unnamed')}", "ALLOW AuthorizationPolicy uses wildcard or empty principal list.")

    # ZSM009: Trust-domain federation bundle hygiene
    if bool(fed.get("wildcard_federation", False)):
        add_finding("ZSM009", "spire-server/federation", "Wildcard trust-domain federation is enabled.")
    for peer in fed.get("peers", []):
        ep = str(peer.get("bundle_endpoint", ""))
        ref = int(peer.get("refresh_interval_sec", 0))
        if not ep.startswith("https://") or ref <= 0 or ref > 300 or not bool(peer.get("pinned_root", False)):
            add_finding("ZSM009", f"federation/{peer.get('trust_domain', 'unknown')}", f"Insecure federation peer config: endpoint={ep!r}, refresh={ref}s.")

    # ZSM010: Egress REGISTRY_ONLY
    if str(egress.get("outbound_traffic_policy", "")).upper() != "REGISTRY_ONLY":
        add_finding("ZSM010", "mesh/egress", f"Outbound traffic policy is {egress.get('outbound_traffic_policy')!r}; REGISTRY_ONLY required.")

    # ZSM012: Emergency bundle rotation readiness
    em_push = int(spire.get("emergency_bundle_push_sec", 9999))
    if not bool(spire.get("dual_key_rotation_enabled", False)) or em_push <= 0 or em_push > 300:
        add_finding("ZSM012", "spire-server/revocation", f"Emergency rotation readiness failed: dual_key={spire.get('dual_key_rotation_enabled')}, push={em_push}s.")

    # ZSM013: Multi-cluster east-west gateway
    if bool(ew.get("enabled", False)):
        if str(ew.get("tls_mode", "")).upper() != "AUTO_PASSTHROUGH" or not bool(ew.get("verify_peer_spiffe_san", False)) or bool(ew.get("cleartext_tunnel", False)):
            add_finding("ZSM013", "gateway/east-west", "East-west multi-cluster gateway lacks AUTO_PASSTHROUGH mTLS SAN verification or permits cleartext tunnel.")

    # ZSM014: Envoy Admin & Control Plane lockdown
    admin_bind = str(cp.get("envoy_admin_bind", ""))
    if not admin_bind.startswith("127.0.0.1:") or not bool(cp.get("xds_mtls_enabled", False)) or not bool(cp.get("rbac_enforced", False)):
        add_finding("ZSM014", "mesh/control-plane", f"Control plane / Envoy admin exposed: bind={admin_bind!r}, xds_mtls={cp.get('xds_mtls_enabled')}, rbac={cp.get('rbac_enforced')}.")

    # ZSM016: Dual-root overlap & NTP clock skew
    overlap = int(spire.get("ca_rotation_overlap_sec", 0))
    skew = int(spire.get("max_clock_skew_sec", 999))
    min_required_overlap = max(3600, 2 * max_svid_ttl_seen) if max_svid_ttl_seen <= 3600 else 7200
    if overlap < min_required_overlap or skew <= 0 or skew > 30:
        add_finding("ZSM016", "spire-server/clock-rotation", f"Rotation overlap {overlap}s < {min_required_overlap}s or clock skew {skew}s > 30s.")

    # ZSM017: Zero-leakage mTLS telemetry
    req_fields = set(tel.get("required_fields", []))
    sample_log = str(tel.get("sample_log_line", ""))
    if (
        not bool(tel.get("structured_access_logs", False))
        or not {"peer_spiffe_id", "tls_version", "authz_decision"}.issubset(req_fields)
        or contains_sensitive_material(sample_log)
    ):
        add_finding("ZSM017", "mesh/telemetry", "Structured mTLS telemetry incomplete or contains leaked private key/JWT material.")

    # ZSM018: Tamper-evident HMAC-SHA256 audit ledger
    if not (bool(ledger.get("enabled", False)) and bool(ledger.get("hmac_sha256_chained", False)) and bool(ledger.get("chain_verified", False))):
        add_finding("ZSM018", "mesh/audit-ledger", "Tamper-evident HMAC-SHA256 workload identity audit ledger is disabled or unverified.")

    # Deduplicate penalty weight per unique rule triggered
    triggered_rules = sorted({f["rule_id"] for f in findings})
    penalty = sum(RULES_CATALOG[rid]["weight"] for rid in triggered_rules)
    score = max(0, 100 - penalty)
    decision = "PASS" if len(findings) == 0 else "FAIL"
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "mesh_name": mesh_name,
        "rules_evaluated": len(RULES_CATALOG),
        "triggered_rules": triggered_rules,
        "finding_count": len(findings),
        "score": score,
        "decision": decision,
        "findings": findings,
    }


def export_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules_arr = []
    for rid in sorted(RULES_CATALOG.keys()):
        meta = RULES_CATALOG[rid]
        rules_arr.append({
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["summary"]},
            "help": {"text": meta["remediation"]},
            "properties": {"severity": meta["severity"], "cwe": meta["cwe"], "tags": ["security", "spiffe", "mtls", meta["cwe"]]},
        })
    results_arr = []
    for f in report.get("findings", []):
        results_arr.append({
            "ruleId": f["rule_id"],
            "level": sev_map.get(f["severity"], "warning"),
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["resource"]},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "properties": {"cwe": f["cwe"], "remediation": f["remediation"]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules_arr,
                    }
                },
                "results": results_arr,
            }
        ],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=TOOL_NAME)
    parser.add_argument("--demo-hardened", action="store_true", help="Audit built-in hardened SPIFFE/mTLS mesh bundle")
    parser.add_argument("--demo-vulnerable", action="store_true", help="Audit built-in vulnerable mesh bundle")
    parser.add_argument("--input", type=str, help="Path to JSON mesh posture bundle")
    parser.add_argument("--format", choices=("summary", "json", "sarif"), default="summary")
    args = parser.parse_args(argv)

    if args.input:
        with open(args.input, "r", encoding="utf-8") as fh:
            bundle = json.load(fh)
    elif args.demo_vulnerable:
        bundle = build_vulnerable_mesh_bundle()
    else:
        bundle = build_hardened_mesh_bundle()

    report = audit_service_mesh_bundle(bundle)
    if args.format == "sarif":
        print(json.dumps(export_sarif(report), indent=2))
    elif args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(f"{TOOL_NAME} v{TOOL_VERSION} | mesh={report['mesh_name']} | decision={report['decision']} | score={report['score']}/100 | findings={report['finding_count']}")
        for f in report["findings"]:
            print(f"  [{f['severity']}] {f['rule_id']} ({f['cwe']}) {f['resource']}: {f['message']}")
    return 0 if report["decision"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
