#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Dependency Multi-Cluster Kubernetes Federation Security & Drift Auditor
(Book130 130th Edition / LS-63 / tool_103).
Implements rules MCLS-001 through MCLS-024 and deterministic cross-cluster RBAC
policy drift detection across production/staging/DR Kubernetes fleets.
"""

from __future__ import annotations

from typing import Any, Dict, List, Set

from k8s_rbac_graph_auditor import K8sFinding, resolve_effective_permissions


def audit_multicluster_fleet(fleet: Dict[str, Any]) -> List[K8sFinding]:
    """
    Audit a multi-cluster Kubernetes security posture against rules MCLS-001..MCLS-024.

    Expected fleet schema:
      fleet_name: str
      clusters: list[dict] (cluster_name, tier, ca_fingerprint, oidc_issuer, oidc_audience,
                            anonymous_auth_enabled, audit_logging_enabled, etcd_encryption_kms_v2,
                            pss_enforce_level, api_server_public_cidr, static_kubeconfig_tokens,
                            gitops_controller_cluster_admin, external_secrets_enabled,
                            network_policy_default_deny, admission_policy_engine,
                            cross_cluster_mtls_strict, spiffe_trust_domain,
                            service_export_allowlist_only, token_max_ttl_seconds,
                            break_glass_jit_enabled, image_signature_verified,
                            node_restriction_enabled, secrets_csi_only,
                            rbac_manifest)
    """
    fleet_name = str(fleet.get("fleet_name", "global-k8s-fleet"))
    clusters = fleet.get("clusters", []) or []
    findings: List[K8sFinding] = []

    ca_map: Dict[str, List[str]] = {}
    td_map: Dict[str, List[str]] = {}

    for c in clusters:
        cname = str(c.get("cluster_name", "unnamed-cluster"))
        ca_fp = str(c.get("ca_fingerprint", ""))
        if ca_fp:
            ca_map.setdefault(ca_fp, []).append(cname)
        td = str(c.get("spiffe_trust_domain", ""))
        if td:
            td_map.setdefault(td, []).append(cname)

        # MCLS-002: Static long-lived kubeconfig tokens / client certs in CI or federation hub
        if c.get("static_kubeconfig_tokens") is True:
            findings.append(K8sFinding(
                "MCLS-002", "CRITICAL", "MCLS", cname, f"Cluster:{cname}",
                "Static long-lived kubeconfig tokens/client-certs used for cross-cluster access.",
                "Migrate cross-cluster authentication to short-lived OIDC / Workload Identity Federation tokens.",
                {"static_kubeconfig_tokens": True},
            ))

        # MCLS-003: Missing OIDC issuer or audience binding
        if not c.get("oidc_issuer") or not c.get("oidc_audience"):
            findings.append(K8sFinding(
                "MCLS-003", "HIGH", "MCLS", cname, f"Cluster:{cname}",
                "Cluster lacks explicit OIDC issuer or cluster-scoped audience binding (cross-cluster token replay risk).",
                "Configure distinct --oidc-client-id / audience per cluster to prevent token replay across clusters.",
                {"oidc_issuer": c.get("oidc_issuer"), "oidc_audience": c.get("oidc_audience")},
            ))

        # MCLS-004: API Server anonymous auth enabled
        if c.get("anonymous_auth_enabled") is True:
            findings.append(K8sFinding(
                "MCLS-004", "CRITICAL", "MCLS", cname, f"Cluster:{cname}",
                "kube-apiserver allows --anonymous-auth=true.",
                "Disable --anonymous-auth=false on all production control planes.",
                {"anonymous_auth_enabled": True},
            ))

        # MCLS-005: API Server audit logging disabled
        if c.get("audit_logging_enabled") is False:
            findings.append(K8sFinding(
                "MCLS-005", "HIGH", "MCLS", cname, f"Cluster:{cname}",
                "Kubernetes API server audit logging is disabled.",
                "Enable structured JSON audit policy logging Metadata/Request for RBAC, secrets, and exec events.",
                {"audit_logging_enabled": False},
            ))

        # MCLS-006: etcd encryption at rest with KMS v2 missing
        if c.get("etcd_encryption_kms_v2") is False:
            findings.append(K8sFinding(
                "MCLS-006", "CRITICAL", "MCLS", cname, f"Cluster:{cname}",
                "etcd Secrets are not encrypted at rest with KMS v2 envelope encryption.",
                "Enable EncryptionConfiguration using kms v2 provider with hardware-backed KEK rotation.",
                {"etcd_encryption_kms_v2": False},
            ))

        # MCLS-007: Pod Security Standards (PSS) not enforced at 'restricted'
        pss = str(c.get("pss_enforce_level", "restricted")).lower()
        if pss != "restricted":
            findings.append(K8sFinding(
                "MCLS-007", "HIGH", "MCLS", cname, f"Cluster:{cname}",
                f"Pod Security Standards enforce level is '{pss}' instead of 'restricted'.",
                "Enforce pod-security.kubernetes.io/enforce=restricted across all application namespaces.",
                {"pss_enforce_level": pss},
            ))

        # MCLS-008: Publicly exposed 0.0.0.0/0 API Server endpoint
        cidr = str(c.get("api_server_public_cidr", ""))
        if cidr in ("0.0.0.0/0", "::/0"):
            findings.append(K8sFinding(
                "MCLS-008", "HIGH", "MCLS", cname, f"Cluster:{cname}",
                f"Kubernetes API Server exposed to global internet ({cidr}).",
                "Restrict API server endpoint to private VPC peering/Tailscale/VPN or strict corporate CIDR allowlists.",
                {"api_server_public_cidr": cidr},
            ))

        # MCLS-009: GitOps controller holds unbounded cluster-admin
        if c.get("gitops_controller_cluster_admin") is True:
            findings.append(K8sFinding(
                "MCLS-009", "HIGH", "MCLS", cname, f"Cluster:{cname}",
                "Multi-cluster GitOps hub controller holds unbounded cluster-admin on spoke cluster.",
                "Scope GitOps spoke ServiceAccounts per tenant namespace and deny ClusterRole/CRD mutation.",
                {"gitops_controller_cluster_admin": True},
            ))

        # MCLS-010: Default-deny NetworkPolicy missing
        if c.get("network_policy_default_deny") is False:
            findings.append(K8sFinding(
                "MCLS-010", "HIGH", "MCLS", cname, f"Cluster:{cname}",
                "Namespaces lack default-deny ingress/egress NetworkPolicies.",
                "Deploy baseline default-deny ingress+egress NetworkPolicies with explicit Cilium/Calico allowlists.",
                {"network_policy_default_deny": False},
            ))

        # MCLS-011: Admission policy engine missing
        if not c.get("admission_policy_engine"):
            findings.append(K8sFinding(
                "MCLS-011", "MEDIUM", "MCLS", cname, f"Cluster:{cname}",
                "No admission policy engine (ValidatingAdmissionPolicy / Kyverno / OPA Gatekeeper) active.",
                "Enable Kubernetes native ValidatingAdmissionPolicy (CEL) to block RBAC and pod-security regressions.",
                {"admission_policy_engine": None},
            ))

        # MCLS-012: Cross-cluster east-west mTLS not STRICT
        if c.get("cross_cluster_mtls_strict") is False:
            findings.append(K8sFinding(
                "MCLS-012", "CRITICAL", "MCLS", cname, f"Cluster:{cname}",
                "Cross-cluster mesh gateway does not enforce STRICT mTLS.",
                "Enforce STRICT SPIFFE mTLS across all multi-cluster east-west gateways.",
                {"cross_cluster_mtls_strict": False},
            ))

        # MCLS-013: Unrestricted multi-cluster ServiceExport (MCS API)
        if c.get("service_export_allowlist_only") is False:
            findings.append(K8sFinding(
                "MCLS-013", "HIGH", "MCLS", cname, f"Cluster:{cname}",
                "Multi-Cluster Services (ServiceExport) not restricted by namespace/service allowlist.",
                "Gate ServiceExport creation via RBAC and admission policies to prevent unintended cross-cluster exposure.",
                {"service_export_allowlist_only": False},
            ))

        # MCLS-014: Projected ServiceAccount token TTL excessive (> 3600s)
        ttl = int(c.get("token_max_ttl_seconds", 3600) or 3600)
        if ttl > 3600:
            findings.append(K8sFinding(
                "MCLS-014", "MEDIUM", "MCLS", cname, f"Cluster:{cname}",
                f"Projected ServiceAccount token max TTL is {ttl}s (> 3600s).",
                "Cap --service-account-max-token-expiration to <= 3600 seconds.",
                {"token_max_ttl_seconds": ttl},
            ))

        # MCLS-015: Break-glass JIT elevation not configured
        if c.get("break_glass_jit_enabled") is False:
            findings.append(K8sFinding(
                "MCLS-015", "MEDIUM", "MCLS", cname, f"Cluster:{cname}",
                "Standing human admin privileges used instead of time-bound JIT break-glass elevation.",
                "Replace standing human cluster-admin bindings with audited 30-minute JIT elevation workflows.",
                {"break_glass_jit_enabled": False},
            ))

        # MCLS-016: Container image cryptographic signature verification disabled
        if c.get("image_signature_verified") is False:
            findings.append(K8sFinding(
                "MCLS-016", "HIGH", "MCLS", cname, f"Cluster:{cname}",
                "Admission controller does not verify container image signatures (Cosign/Sigstore).",
                "Require signed image digests via admission policy before pods can bind privileged ServiceAccounts.",
                {"image_signature_verified": False},
            ))

        # MCLS-017: NodeRestriction admission plugin disabled
        if c.get("node_restriction_enabled") is False:
            findings.append(K8sFinding(
                "MCLS-017", "CRITICAL", "MCLS", cname, f"Cluster:{cname}",
                "NodeRestriction admission plugin is disabled; compromised kubelets can modify arbitrary node/pod labels.",
                "Enable --enable-admission-plugins=NodeRestriction on kube-apiserver.",
                {"node_restriction_enabled": False},
            ))

        # MCLS-018: Long-lived static Secret-based SA tokens permitted
        if c.get("legacy_secret_sa_tokens_allowed") is True:
            findings.append(K8sFinding(
                "MCLS-018", "HIGH", "MCLS", cname, f"Cluster:{cname}",
                "Legacy non-expiring kubernetes.io/service-account-token Secrets are allowed.",
                "Block legacy SA token Secrets via admission policy; mandate bound TokenRequest projected volumes.",
                {"legacy_secret_sa_tokens_allowed": True},
            ))

        # MCLS-019: External Secrets / CSI secret synchronization missing
        if c.get("external_secrets_enabled") is False:
            findings.append(K8sFinding(
                "MCLS-019", "LOW", "MCLS", cname, f"Cluster:{cname}",
                "Cluster lacks External Secrets Operator or Secrets Store CSI Driver integration.",
                "Source application credentials dynamically from Vault/KMS via CSI/ESO rather than static Kubernetes Secrets.",
                {"external_secrets_enabled": False},
            ))

        # MCLS-020: Cross-tier federation (staging/dev federated directly with production)
        peers = c.get("federated_peers", []) or []
        tier = str(c.get("tier", "prod")).lower()
        for peer in peers:
            ptier = str(peer.get("tier", "")).lower()
            if tier == "prod" and ptier in ("dev", "staging", "sandbox"):
                findings.append(K8sFinding(
                    "MCLS-020", "CRITICAL", "MCLS", cname, f"Cluster:{cname}",
                    f"Production cluster '{cname}' is directly federated with lower-tier '{peer.get('name')}' ({ptier}).",
                    "Strictly isolate production trust domains and mesh federation from dev/staging clusters.",
                    {"peer": peer},
                ))

        # MCLS-021: Unbounded API Priority & Fairness / Webhook failurePolicy=Ignore on security gates
        if c.get("security_webhook_fail_open") is True:
            findings.append(K8sFinding(
                "MCLS-021", "HIGH", "MCLS", cname, f"Cluster:{cname}",
                "Security validating webhook uses failurePolicy: Ignore (fail-open under load or DoS).",
                "Configure failurePolicy: Fail on security policy webhooks with HA multi-zone replicas.",
                {"security_webhook_fail_open": True},
            ))

        # MCLS-022: Control-plane egress unrestricted (SSRF / exfiltration risk)
        if c.get("control_plane_egress_unrestricted") is True:
            findings.append(K8sFinding(
                "MCLS-022", "MEDIUM", "MCLS", cname, f"Cluster:{cname}",
                "Control-plane / webhook egress has no Konnectivity/egress-proxy allowlist.",
                "Route API server webhook calls through egress proxy with strict allowlisted destinations.",
                {"control_plane_egress_unrestricted": True},
            ))

    # MCLS-001: Shared root CA private key across distinct clusters (blast-radius collapse)
    for fp, cnames in ca_map.items():
        if len(cnames) > 1:
            findings.append(K8sFinding(
                "MCLS-001", "CRITICAL", "MCLS", fleet_name, f"Fleet:{fleet_name}",
                f"Identical cluster root CA fingerprint '{fp[:12]}' shared across clusters: {', '.join(cnames)}.",
                "Provision distinct intermediate/root CAs per cluster so compromise of one cluster cannot forge certs for others.",
                {"ca_fingerprint": fp, "clusters": cnames},
            ))

    # MCLS-023: Identical SPIFFE trust domain reused across clusters without isolation
    for td, cnames in td_map.items():
        if len(cnames) > 1:
            findings.append(K8sFinding(
                "MCLS-023", "HIGH", "MCLS", fleet_name, f"Fleet:{fleet_name}",
                f"Duplicate SPIFFE trust domain '{td}' shared across clusters: {', '.join(cnames)}.",
                "Assign unique per-cluster SPIFFE trust domains and federate explicitly via trust bundles.",
                {"trust_domain": td, "clusters": cnames},
            ))

    # MCLS-024: Cross-cluster RBAC privilege drift across same-tier clusters
    prod_clusters = [c for c in clusters if str(c.get("tier", "prod")).lower() == "prod" and c.get("rbac_manifest")]
    if len(prod_clusters) >= 2:
        drift = diff_multicluster_rbac(prod_clusters)
        if drift["drifted_subjects"]:
            findings.append(K8sFinding(
                "MCLS-024", "HIGH", "MCLS", fleet_name, f"Fleet:{fleet_name}",
                f"RBAC privilege drift detected across {len(prod_clusters)} prod clusters for {len(drift['drifted_subjects'])} subjects.",
                "Reconcile cluster RBAC manifests from a single signed GitOps baseline and block manual kubectl edits.",
                {"drifted_subjects": drift["drifted_subjects"]},
            ))

    return findings


def diff_multicluster_rbac(clusters: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compare effective RBAC permission tuples across clusters to detect privilege drift."""
    per_cluster: Dict[str, Dict[str, Set[str]]] = {}
    all_subjects: Set[str] = set()

    for c in clusters:
        cname = str(c.get("cluster_name", "unnamed"))
        grants = resolve_effective_permissions(c.get("rbac_manifest", {}))
        subj_perms: Dict[str, Set[str]] = {}
        for skey, g_list in grants.items():
            all_subjects.add(skey)
            sigs: Set[str] = set()
            for g in g_list:
                sigs.add(
                    f"{g['scope']}|{','.join(sorted(g['apiGroups']))}|{','.join(sorted(g['resources']))}|{','.join(sorted(g['verbs']))}"
                )
            subj_perms[skey] = sigs
        per_cluster[cname] = subj_perms

    drifted: Dict[str, Dict[str, List[str]]] = {}
    for skey in sorted(all_subjects):
        snapshots = {cn: per_cluster[cn].get(skey, set()) for cn in per_cluster}
        unique_sets = {frozenset(s) for s in snapshots.values()}
        if len(unique_sets) > 1:
            drifted[skey] = {cn: sorted(s) for cn, s in snapshots.items()}

    return {"clusters_compared": sorted(per_cluster.keys()), "drifted_subjects": drifted}
