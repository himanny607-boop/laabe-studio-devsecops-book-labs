#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Comprehensive 92-Test Zero-Dependency Unit Test Suite for Book130 (130th Edition)
(Kubernetes RBAC + Multi-Hop Escalation Graph + Multi-Cluster Federation + Synthesizer + SARIF Gate).
Run with: PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_k8s_rbac_security_suite.py
"""

from __future__ import annotations

import json
import unittest

from k8s_multicluster_policy_auditor import audit_multicluster_fleet, diff_multicluster_rbac
from k8s_rbac_graph_auditor import (
    audit_k8s_rbac,
    build_escalation_graph,
    find_escalation_paths,
    resolve_effective_permissions,
)
from k8s_rbac_least_privilege_synthesizer import (
    compute_privilege_reduction_ratio,
    synthesize_least_privilege_roles,
)
from unified_k8s_rbac_sarif_gate import evaluate_fleet


def make_clean_rbac(cluster_name: str = "prod-us-west") -> dict:
    return {
        "cluster_name": cluster_name,
        "roles": [
            {
                "metadata": {"name": "checkout-reader", "namespace": "payments"},
                "rules": [
                    {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"], "resourceNames": ["checkout-cfg"]},
                ],
            }
        ],
        "cluster_roles": [],
        "role_bindings": [
            {
                "metadata": {"name": "checkout-reader-bind", "namespace": "payments"},
                "subjects": [{"kind": "ServiceAccount", "name": "checkout-sa", "namespace": "payments"}],
                "roleRef": {"kind": "Role", "name": "checkout-reader"},
            }
        ],
        "cluster_role_bindings": [],
        "pods": [
            {"name": "checkout-0", "namespace": "payments", "serviceAccountName": "checkout-sa", "automountServiceAccountToken": False, "needs_k8s_api": False}
        ],
    }


def make_clean_cluster(name: str, ca_fp: str, td: str) -> dict:
    return {
        "cluster_name": name,
        "tier": "prod",
        "ca_fingerprint": ca_fp,
        "oidc_issuer": f"https://oidc.{name}.quantong.internal",
        "oidc_audience": f"k8s-{name}",
        "anonymous_auth_enabled": False,
        "audit_logging_enabled": True,
        "etcd_encryption_kms_v2": True,
        "pss_enforce_level": "restricted",
        "api_server_public_cidr": "10.24.0.0/16",
        "static_kubeconfig_tokens": False,
        "gitops_controller_cluster_admin": False,
        "external_secrets_enabled": True,
        "network_policy_default_deny": True,
        "admission_policy_engine": "ValidatingAdmissionPolicy",
        "cross_cluster_mtls_strict": True,
        "spiffe_trust_domain": td,
        "service_export_allowlist_only": True,
        "token_max_ttl_seconds": 1800,
        "break_glass_jit_enabled": True,
        "image_signature_verified": True,
        "node_restriction_enabled": True,
        "legacy_secret_sa_tokens_allowed": False,
        "federated_peers": [],
        "security_webhook_fail_open": False,
        "control_plane_egress_unrestricted": False,
        "rbac_manifest": make_clean_rbac(name),
    }


def make_clean_fleet() -> dict:
    return {
        "fleet_name": "quantong-global-prod",
        "clusters": [
            make_clean_cluster("prod-us-west", "aa11bb22cc33dd44ee55", "prod-usw.quantong.internal"),
            make_clean_cluster("prod-eu-central", "ff99ee88dd77cc66bb55", "prod-euc.quantong.internal"),
        ],
    }


def make_single_role_manifest(rule: dict, scope: str = "cluster", subj_name: str = "worker-sa", subj_kind: str = "ServiceAccount") -> dict:
    if scope == "cluster":
        return {
            "cluster_name": "test-cluster",
            "cluster_roles": [{"metadata": {"name": "test-cr"}, "rules": [rule]}],
            "cluster_role_bindings": [{
                "metadata": {"name": "test-crb"},
                "subjects": [{"kind": subj_kind, "name": subj_name, "namespace": "app"}],
                "roleRef": {"kind": "ClusterRole", "name": "test-cr"},
            }],
        }
    return {
        "cluster_name": "test-cluster",
        "roles": [{"metadata": {"name": "test-r", "namespace": scope}, "rules": [rule]}],
        "role_bindings": [{
            "metadata": {"name": "test-rb", "namespace": scope},
            "subjects": [{"kind": subj_kind, "name": subj_name, "namespace": scope}],
            "roleRef": {"kind": "Role", "name": "test-r"},
        }],
    }


class TestRBACHygieneRules(unittest.TestCase):
    def _rules(self, manifest):
        return {f.rule_id for f in audit_k8s_rbac(manifest)}

    def test_01_clean_rbac_zero_findings(self):
        self.assertEqual(self._rules(make_clean_rbac()), set())

    def test_02_rbac_001_unauthenticated_binding(self):
        m = make_clean_rbac()
        m["cluster_role_bindings"].append({
            "metadata": {"name": "anon-bind"},
            "subjects": [{"kind": "Group", "name": "system:unauthenticated"}],
            "roleRef": {"kind": "ClusterRole", "name": "view"},
        })
        self.assertIn("RBAC-001", self._rules(m))

    def test_03_rbac_001_anonymous_user(self):
        m = make_clean_rbac()
        m["role_bindings"].append({
            "metadata": {"name": "anon-u", "namespace": "payments"},
            "subjects": [{"kind": "User", "name": "system:anonymous"}],
            "roleRef": {"kind": "Role", "name": "checkout-reader"},
        })
        self.assertIn("RBAC-001", self._rules(m))

    def test_04_rbac_002_system_authenticated_broad(self):
        m = make_clean_rbac()
        m["cluster_role_bindings"].append({
            "metadata": {"name": "all-auth"},
            "subjects": [{"kind": "Group", "name": "system:authenticated"}],
            "roleRef": {"kind": "ClusterRole", "name": "edit"},
        })
        self.assertIn("RBAC-002", self._rules(m))

    def test_05_rbac_002_system_discovery_allowed(self):
        m = make_clean_rbac()
        m["cluster_role_bindings"].append({
            "metadata": {"name": "disc"},
            "subjects": [{"kind": "Group", "name": "system:authenticated"}],
            "roleRef": {"kind": "ClusterRole", "name": "system:discovery"},
        })
        self.assertNotIn("RBAC-002", self._rules(m))

    def test_06_rbac_003_direct_cluster_admin(self):
        m = make_clean_rbac()
        m["cluster_role_bindings"].append({
            "metadata": {"name": "dev-admin"},
            "subjects": [{"kind": "User", "name": "alice@quantong.example"}],
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
        })
        rules = self._rules(m)
        self.assertIn("RBAC-003", rules)
        self.assertIn("ESCL-001", rules)

    def test_07_rbac_004_default_sa_bound(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}, scope="app", subj_name="default")
        self.assertIn("RBAC-004", self._rules(m))

    def test_08_rbac_005_cross_namespace_sa(self):
        m = make_clean_rbac()
        m["role_bindings"][0]["subjects"][0]["namespace"] = "other-ns"
        self.assertIn("RBAC-005", self._rules(m))

    def test_09_rbac_006_wildcard_verb(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["configmaps"], "verbs": ["*"]}, scope="app")
        self.assertIn("RBAC-006", self._rules(m))

    def test_10_rbac_007_wildcard_resource(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["*"], "verbs": ["get"]}, scope="app")
        self.assertIn("RBAC-007", self._rules(m))

    def test_11_rbac_008_wildcard_apigroup(self):
        m = make_single_role_manifest({"apiGroups": ["*"], "resources": ["configmaps"], "verbs": ["get"]}, scope="app")
        self.assertIn("RBAC-008", self._rules(m))

    def test_12_rbac_009_cluster_secrets_read(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}, scope="cluster")
        self.assertIn("RBAC-009", self._rules(m))

    def test_13_rbac_009_scoped_secret_resource_names_ok(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"], "resourceNames": ["my-tls"]}, scope="app")
        self.assertNotIn("RBAC-009", self._rules(m))

    def test_14_rbac_010_pods_exec(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}, scope="app")
        self.assertIn("RBAC-010", self._rules(m))

    def test_15_rbac_010_pods_attach(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["pods/attach"], "verbs": ["create"]}, scope="app")
        self.assertIn("RBAC-010", self._rules(m))

    def test_16_rbac_011_pods_portforward(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["pods/portforward"], "verbs": ["create"]}, scope="app")
        self.assertIn("RBAC-011", self._rules(m))

    def test_17_rbac_012_pods_create(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}, scope="app")
        self.assertIn("RBAC-012", self._rules(m))

    def test_18_rbac_012_daemonsets_create(self):
        m = make_single_role_manifest({"apiGroups": ["apps"], "resources": ["daemonsets"], "verbs": ["create"]}, scope="app")
        self.assertIn("RBAC-012", self._rules(m))

    def test_19_rbac_013_escalate_verb(self):
        m = make_single_role_manifest({"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"], "verbs": ["escalate"]})
        self.assertIn("RBAC-013", self._rules(m))

    def test_20_rbac_014_bind_verb(self):
        m = make_single_role_manifest({"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"], "verbs": ["bind"]})
        self.assertIn("RBAC-014", self._rules(m))

    def test_21_rbac_015_clusterrolebinding_create(self):
        m = make_single_role_manifest({"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterrolebindings"], "verbs": ["create"]})
        self.assertIn("RBAC-015", self._rules(m))

    def test_22_rbac_016_impersonate_users(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["users"], "verbs": ["impersonate"]})
        self.assertIn("RBAC-016", self._rules(m))

    def test_23_rbac_017_tokenrequest_create(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}, scope="app")
        self.assertIn("RBAC-017", self._rules(m))

    def test_24_rbac_018_csr_approval(self):
        m = make_single_role_manifest({"apiGroups": ["certificates.k8s.io"], "resources": ["certificatesigningrequests/approval"], "verbs": ["update"]})
        self.assertIn("RBAC-018", self._rules(m))

    def test_25_rbac_019_mutating_webhook_create(self):
        m = make_single_role_manifest({"apiGroups": ["admissionregistration.k8s.io"], "resources": ["mutatingwebhookconfigurations"], "verbs": ["create"]})
        self.assertIn("RBAC-019", self._rules(m))

    def test_26_rbac_020_nodes_proxy(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get"]})
        self.assertIn("RBAC-020", self._rules(m))

    def test_27_rbac_021_aggregated_clusterrole(self):
        m = make_clean_rbac()
        m["cluster_roles"].append({"metadata": {"name": "agg-view"}, "aggregationRule": {"clusterRoleSelectors": [{"matchLabels": {"agg": "true"}}]}, "rules": []})
        self.assertIn("RBAC-021", self._rules(m))

    def test_28_rbac_022_cluster_pv_create(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["persistentvolumes"], "verbs": ["create"]})
        self.assertIn("RBAC-022", self._rules(m))

    def test_29_rbac_023_nodes_patch(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["nodes"], "verbs": ["patch"]})
        self.assertIn("RBAC-023", self._rules(m))

    def test_30_rbac_024_netpol_delete(self):
        m = make_single_role_manifest({"apiGroups": ["networking.k8s.io"], "resources": ["networkpolicies"], "verbs": ["delete"]}, scope="app")
        self.assertIn("RBAC-024", self._rules(m))

    def test_31_rbac_025_crd_create(self):
        m = make_single_role_manifest({"apiGroups": ["apiextensions.k8s.io"], "resources": ["customresourcedefinitions"], "verbs": ["create"]})
        self.assertIn("RBAC-025", self._rules(m))

    def test_32_rbac_026_cluster_configmaps_patch(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["configmaps"], "verbs": ["patch"]})
        self.assertIn("RBAC-026", self._rules(m))

    def test_33_rbac_027_namespaces_patch(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["namespaces"], "verbs": ["patch"]})
        self.assertIn("RBAC-027", self._rules(m))

    def test_34_rbac_028_nonresource_metrics(self):
        m = make_single_role_manifest({"nonResourceURLs": ["/metrics"], "verbs": ["get"]})
        self.assertIn("RBAC-028", self._rules(m))

    def test_35_rbac_029_endpoints_patch(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["endpoints"], "verbs": ["patch"]}, scope="app")
        self.assertIn("RBAC-029", self._rules(m))

    def test_36_rbac_029_endpointslices_create(self):
        m = make_single_role_manifest({"apiGroups": ["discovery.k8s.io"], "resources": ["endpointslices"], "verbs": ["create"]}, scope="app")
        self.assertIn("RBAC-029", self._rules(m))

    def test_37_rbac_030_automount_sa_token_true(self):
        m = make_clean_rbac()
        m["pods"][0]["automountServiceAccountToken"] = True
        self.assertIn("RBAC-030", self._rules(m))


class TestEscalationGraphEngine(unittest.TestCase):
    def test_38_direct_escl_001_wildcard_all(self):
        m = make_single_role_manifest({"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]})
        g = build_escalation_graph(m)
        paths = find_escalation_paths(g, "SA:app/worker-sa")
        self.assertTrue(any(p[0][2] == "ESCL-001" for p in paths))

    def test_39_escl_002_crb_patch(self):
        m = make_single_role_manifest({"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterrolebindings"], "verbs": ["patch"]})
        paths = find_escalation_paths(build_escalation_graph(m), "SA:app/worker-sa")
        self.assertTrue(any(p[0][2] == "ESCL-002" for p in paths))

    def test_40_escl_003_clusterrole_bind(self):
        m = make_single_role_manifest({"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"], "verbs": ["bind"]})
        paths = find_escalation_paths(build_escalation_graph(m), "SA:app/worker-sa")
        self.assertTrue(any(p[0][2] == "ESCL-003" for p in paths))

    def test_41_escl_004_group_impersonate(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["groups"], "verbs": ["impersonate"]})
        paths = find_escalation_paths(build_escalation_graph(m), "SA:app/worker-sa")
        self.assertTrue(any(p[0][2] == "ESCL-004" for p in paths))

    def test_42_multihop_2hop_token_mint_to_cluster_admin(self):
        m = {
            "cluster_name": "chain-cluster",
            "roles": [
                {"metadata": {"name": "minter", "namespace": "ops"}, "rules": [{"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}]},
            ],
            "cluster_roles": [
                {"metadata": {"name": "crb-writer"}, "rules": [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterrolebindings"], "verbs": ["create"]}]},
            ],
            "role_bindings": [
                {"metadata": {"name": "rb1", "namespace": "ops"}, "subjects": [{"kind": "ServiceAccount", "name": "ci-runner", "namespace": "ops"}], "roleRef": {"kind": "Role", "name": "minter"}},
            ],
            "cluster_role_bindings": [
                {"metadata": {"name": "crb1"}, "subjects": [{"kind": "ServiceAccount", "name": "ops-controller", "namespace": "ops"}], "roleRef": {"kind": "ClusterRole", "name": "crb-writer"}},
            ],
            "pods": [
                {"name": "ops-ctrl-0", "namespace": "ops", "serviceAccountName": "ops-controller", "automountServiceAccountToken": True, "needs_k8s_api": True}
            ],
        }
        g = build_escalation_graph(m)
        paths = find_escalation_paths(g, "SA:ops/ci-runner", "CLUSTER_ADMIN")
        self.assertEqual(len(paths[0]), 2)
        self.assertEqual(paths[0][0][2], "ESCL-005")
        self.assertEqual(paths[0][1][2], "ESCL-002")

    def test_43_multihop_3hop_exec_podcreate_secrets(self):
        m = {
            "cluster_name": "chain3",
            "roles": [
                {"metadata": {"name": "r-exec", "namespace": "dev"}, "rules": [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}]},
                {"metadata": {"name": "r-pod", "namespace": "dev"}, "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]},
            ],
            "cluster_roles": [
                {"metadata": {"name": "r-sec"}, "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}]},
            ],
            "role_bindings": [
                {"metadata": {"name": "b1", "namespace": "dev"}, "subjects": [{"kind": "ServiceAccount", "name": "sa-1", "namespace": "dev"}], "roleRef": {"kind": "Role", "name": "r-exec"}},
                {"metadata": {"name": "b2", "namespace": "dev"}, "subjects": [{"kind": "ServiceAccount", "name": "sa-2", "namespace": "dev"}], "roleRef": {"kind": "Role", "name": "r-pod"}},
            ],
            "cluster_role_bindings": [
                {"metadata": {"name": "b3"}, "subjects": [{"kind": "ServiceAccount", "name": "sa-3", "namespace": "dev"}], "roleRef": {"kind": "ClusterRole", "name": "r-sec"}},
            ],
            "pods": [
                {"name": "p2", "namespace": "dev", "serviceAccountName": "sa-2", "automountServiceAccountToken": True, "needs_k8s_api": True},
                {"name": "p3", "namespace": "dev", "serviceAccountName": "sa-3", "automountServiceAccountToken": True, "needs_k8s_api": True},
            ],
        }
        g = build_escalation_graph(m)
        paths = find_escalation_paths(g, "SA:dev/sa-1", "CLUSTER_ADMIN")
        self.assertTrue(len(paths) >= 1)
        self.assertEqual(min(len(p) for p in paths), 2)  # sa-1 -> sa-3 -> CLUSTER_ADMIN via ESCL-007 + ESCL-008

    def test_44_escl_006_deployment_create_pivot(self):
        m = make_single_role_manifest({"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["create"]}, scope="ops")
        m["pods"] = [{"name": "admin-p", "namespace": "ops", "serviceAccountName": "priv-sa", "automountServiceAccountToken": True, "needs_k8s_api": True}]
        m.setdefault("cluster_role_bindings", []).append({
            "metadata": {"name": "priv-bind"},
            "subjects": [{"kind": "ServiceAccount", "name": "priv-sa", "namespace": "ops"}],
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
        })
        paths = find_escalation_paths(build_escalation_graph(m), "SA:ops/worker-sa")
        self.assertEqual(paths[0][0][2], "ESCL-006")

    def test_45_escl_008_cluster_secrets_get(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]})
        paths = find_escalation_paths(build_escalation_graph(m), "SA:app/worker-sa")
        self.assertEqual(paths[0][0][2], "ESCL-008")

    def test_46_escl_009_csr_approval_and_signers(self):
        m = {
            "cluster_name": "csr-c",
            "cluster_roles": [{
                "metadata": {"name": "csr-approver"},
                "rules": [
                    {"apiGroups": ["certificates.k8s.io"], "resources": ["certificatesigningrequests/approval"], "verbs": ["update"]},
                    {"apiGroups": ["certificates.k8s.io"], "resources": ["signers"], "verbs": ["approve"]},
                ],
            }],
            "cluster_role_bindings": [{
                "metadata": {"name": "b"},
                "subjects": [{"kind": "ServiceAccount", "name": "cert-bot", "namespace": "infra"}],
                "roleRef": {"kind": "ClusterRole", "name": "csr-approver"},
            }],
        }
        paths = find_escalation_paths(build_escalation_graph(m), "SA:infra/cert-bot")
        self.assertEqual(paths[0][0][2], "ESCL-009")

    def test_47_escl_010_mutating_webhook(self):
        m = make_single_role_manifest({"apiGroups": ["admissionregistration.k8s.io"], "resources": ["mutatingwebhookconfigurations"], "verbs": ["create"]})
        paths = find_escalation_paths(build_escalation_graph(m), "SA:app/worker-sa")
        self.assertEqual(paths[0][0][2], "ESCL-010")

    def test_48_escl_010_nodes_proxy(self):
        m = make_single_role_manifest({"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["create"]})
        paths = find_escalation_paths(build_escalation_graph(m), "SA:app/worker-sa")
        self.assertEqual(paths[0][0][2], "ESCL-010")

    def test_49_no_escalation_path_for_clean_sa(self):
        g = build_escalation_graph(make_clean_rbac())
        self.assertEqual(find_escalation_paths(g, "SA:payments/checkout-sa"), [])

    def test_50_resolve_effective_permissions_count(self):
        perms = resolve_effective_permissions(make_clean_rbac())
        self.assertIn("SA:payments/checkout-sa", perms)
        self.assertEqual(len(perms["SA:payments/checkout-sa"]), 1)

    def test_51_system_masters_excluded_from_escl_alert(self):
        m = make_clean_rbac()
        m["cluster_role_bindings"].append({
            "metadata": {"name": "masters"},
            "subjects": [{"kind": "Group", "name": "system:masters"}],
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
        })
        escl = [f for f in audit_k8s_rbac(m) if f.domain == "ESCL"]
        self.assertEqual(escl, [])


class TestMultiClusterFederationRules(unittest.TestCase):
    def _rules(self, fleet):
        return {f.rule_id for f in audit_multicluster_fleet(fleet)}

    def test_52_clean_fleet_zero_findings(self):
        self.assertEqual(self._rules(make_clean_fleet()), set())

    def test_53_mcls_001_shared_root_ca(self):
        fl = make_clean_fleet()
        fl["clusters"][1]["ca_fingerprint"] = fl["clusters"][0]["ca_fingerprint"]
        self.assertIn("MCLS-001", self._rules(fl))

    def test_54_mcls_002_static_kubeconfig_tokens(self):
        fl = make_clean_fleet(); fl["clusters"][0]["static_kubeconfig_tokens"] = True
        self.assertIn("MCLS-002", self._rules(fl))

    def test_55_mcls_003_missing_oidc_audience(self):
        fl = make_clean_fleet(); fl["clusters"][0]["oidc_audience"] = ""
        self.assertIn("MCLS-003", self._rules(fl))

    def test_56_mcls_004_anonymous_auth(self):
        fl = make_clean_fleet(); fl["clusters"][0]["anonymous_auth_enabled"] = True
        self.assertIn("MCLS-004", self._rules(fl))

    def test_57_mcls_005_audit_logging_off(self):
        fl = make_clean_fleet(); fl["clusters"][0]["audit_logging_enabled"] = False
        self.assertIn("MCLS-005", self._rules(fl))

    def test_58_mcls_006_etcd_kms_v2_off(self):
        fl = make_clean_fleet(); fl["clusters"][0]["etcd_encryption_kms_v2"] = False
        self.assertIn("MCLS-006", self._rules(fl))

    def test_59_mcls_007_pss_baseline_not_restricted(self):
        fl = make_clean_fleet(); fl["clusters"][0]["pss_enforce_level"] = "baseline"
        self.assertIn("MCLS-007", self._rules(fl))

    def test_60_mcls_008_public_api_server_zero_cidr(self):
        fl = make_clean_fleet(); fl["clusters"][0]["api_server_public_cidr"] = "0.0.0.0/0"
        self.assertIn("MCLS-008", self._rules(fl))

    def test_61_mcls_009_gitops_cluster_admin(self):
        fl = make_clean_fleet(); fl["clusters"][0]["gitops_controller_cluster_admin"] = True
        self.assertIn("MCLS-009", self._rules(fl))

    def test_62_mcls_010_missing_default_deny_netpol(self):
        fl = make_clean_fleet(); fl["clusters"][0]["network_policy_default_deny"] = False
        self.assertIn("MCLS-010", self._rules(fl))

    def test_63_mcls_011_missing_admission_engine(self):
        fl = make_clean_fleet(); fl["clusters"][0]["admission_policy_engine"] = ""
        self.assertIn("MCLS-011", self._rules(fl))

    def test_64_mcls_012_cross_cluster_mtls_not_strict(self):
        fl = make_clean_fleet(); fl["clusters"][0]["cross_cluster_mtls_strict"] = False
        self.assertIn("MCLS-012", self._rules(fl))

    def test_65_mcls_013_unrestricted_service_export(self):
        fl = make_clean_fleet(); fl["clusters"][0]["service_export_allowlist_only"] = False
        self.assertIn("MCLS-013", self._rules(fl))

    def test_66_mcls_014_excessive_token_ttl(self):
        fl = make_clean_fleet(); fl["clusters"][0]["token_max_ttl_seconds"] = 86400
        self.assertIn("MCLS-014", self._rules(fl))

    def test_67_mcls_015_no_jit_break_glass(self):
        fl = make_clean_fleet(); fl["clusters"][0]["break_glass_jit_enabled"] = False
        self.assertIn("MCLS-015", self._rules(fl))

    def test_68_mcls_016_image_sig_unverified(self):
        fl = make_clean_fleet(); fl["clusters"][0]["image_signature_verified"] = False
        self.assertIn("MCLS-016", self._rules(fl))

    def test_69_mcls_017_node_restriction_disabled(self):
        fl = make_clean_fleet(); fl["clusters"][0]["node_restriction_enabled"] = False
        self.assertIn("MCLS-017", self._rules(fl))

    def test_70_mcls_018_legacy_secret_sa_tokens(self):
        fl = make_clean_fleet(); fl["clusters"][0]["legacy_secret_sa_tokens_allowed"] = True
        self.assertIn("MCLS-018", self._rules(fl))

    def test_71_mcls_019_external_secrets_disabled(self):
        fl = make_clean_fleet(); fl["clusters"][0]["external_secrets_enabled"] = False
        self.assertIn("MCLS-019", self._rules(fl))

    def test_72_mcls_020_prod_federated_with_staging(self):
        fl = make_clean_fleet()
        fl["clusters"][0]["federated_peers"] = [{"name": "staging-us", "tier": "staging"}]
        self.assertIn("MCLS-020", self._rules(fl))

    def test_73_mcls_021_webhook_fail_open(self):
        fl = make_clean_fleet(); fl["clusters"][0]["security_webhook_fail_open"] = True
        self.assertIn("MCLS-021", self._rules(fl))

    def test_74_mcls_022_unrestricted_cp_egress(self):
        fl = make_clean_fleet(); fl["clusters"][0]["control_plane_egress_unrestricted"] = True
        self.assertIn("MCLS-022", self._rules(fl))

    def test_75_mcls_023_duplicate_spiffe_trust_domain(self):
        fl = make_clean_fleet()
        fl["clusters"][1]["spiffe_trust_domain"] = fl["clusters"][0]["spiffe_trust_domain"]
        self.assertIn("MCLS-023", self._rules(fl))

    def test_76_mcls_024_cross_cluster_rbac_drift(self):
        fl = make_clean_fleet()
        fl["clusters"][1]["rbac_manifest"]["roles"][0]["rules"][0]["verbs"] = ["get", "patch"]
        self.assertIn("MCLS-024", self._rules(fl))

    def test_77_diff_multicluster_rbac_clean(self):
        fl = make_clean_fleet()
        diff = diff_multicluster_rbac(fl["clusters"])
        self.assertEqual(diff["drifted_subjects"], {})

    def test_78_diff_multicluster_rbac_detects_extra_subject(self):
        fl = make_clean_fleet()
        fl["clusters"][0]["rbac_manifest"]["role_bindings"].append({
            "metadata": {"name": "extra-rb", "namespace": "payments"},
            "subjects": [{"kind": "ServiceAccount", "name": "rogue-sa", "namespace": "payments"}],
            "roleRef": {"kind": "Role", "name": "checkout-reader"},
        })
        diff = diff_multicluster_rbac(fl["clusters"])
        self.assertIn("SA:payments/rogue-sa", diff["drifted_subjects"])


class TestSynthesizerAndSARIFGate(unittest.TestCase):
    def test_79_synthesize_minimal_role_from_audit_events(self):
        events = [
            {"user": "system:serviceaccount:payments:ledger", "verb": "get", "objectRef": {"apiGroup": "", "resource": "configmaps", "namespace": "payments", "name": "rates"}, "responseStatus": {"code": 200}},
            {"user": "system:serviceaccount:payments:ledger", "verb": "get", "objectRef": {"apiGroup": "", "resource": "secrets", "namespace": "payments", "name": "db-pass"}, "responseStatus": {"code": 200}},
        ]
        res = synthesize_least_privilege_roles(events)
        self.assertEqual(len(res["roles"]), 1)
        self.assertEqual(len(res["role_bindings"]), 1)
        self.assertEqual(len(res["flagged_sensitive_access"]), 1)
        rules = res["roles"][0]["rules"]
        sec_rule = [r for r in rules if r["resources"] == ["secrets"]][0]
        self.assertEqual(sec_rule["resourceNames"], ["db-pass"])

    def test_80_synthesize_skips_403_denied_events(self):
        events = [
            {"user": "system:serviceaccount:app:web", "verb": "delete", "objectRef": {"apiGroup": "", "resource": "secrets", "namespace": "app"}, "responseStatus": {"code": 403}},
        ]
        res = synthesize_least_privilege_roles(events)
        self.assertEqual(res["roles"], [])
        self.assertEqual(res["skipped_events"], 1)

    def test_81_synthesize_forbids_dangerous_verbs(self):
        events = [
            {"user": "system:serviceaccount:app:web", "verb": "impersonate", "objectRef": {"apiGroup": "", "resource": "users", "namespace": "app"}, "responseStatus": {"code": 200}},
        ]
        res = synthesize_least_privilege_roles(events)
        self.assertEqual(res["roles"], [])

    def test_82_synthesize_handles_subresources(self):
        events = [
            {"user": "system:serviceaccount:obs:agent", "verb": "get", "objectRef": {"apiGroup": "", "resource": "pods", "subresource": "log", "namespace": "obs"}, "responseStatus": {"code": 200}},
        ]
        res = synthesize_least_privilege_roles(events)
        self.assertEqual(res["roles"][0]["rules"][0]["resources"], ["pods/log"])

    def test_83_synthesize_ignores_non_sa_users(self):
        events = [
            {"user": "alice@corp.example", "verb": "get", "objectRef": {"apiGroup": "", "resource": "pods", "namespace": "dev"}, "responseStatus": {"code": 200}},
        ]
        res = synthesize_least_privilege_roles(events)
        self.assertEqual(res["roles"], [])
        self.assertEqual(res["skipped_events"], 1)

    def test_84_synthesize_omits_resourcenames_when_list_present(self):
        events = [
            {"user": "system:serviceaccount:app:sync", "verb": "get", "objectRef": {"apiGroup": "", "resource": "configmaps", "namespace": "app", "name": "c1"}, "responseStatus": {"code": 200}},
            {"user": "system:serviceaccount:app:sync", "verb": "list", "objectRef": {"apiGroup": "", "resource": "configmaps", "namespace": "app"}, "responseStatus": {"code": 200}},
        ]
        res = synthesize_least_privilege_roles(events)
        self.assertNotIn("resourceNames", res["roles"][0]["rules"][0])

    def test_85_privilege_reduction_ratio_math(self):
        self.assertEqual(compute_privilege_reduction_ratio(100, 6), 94.0)
        self.assertEqual(compute_privilege_reduction_ratio(0, 0), 0.0)

    def test_86_evaluate_clean_fleet_exit_zero(self):
        rc, findings, sarif = evaluate_fleet(make_clean_fleet())
        self.assertEqual(rc, 0)
        self.assertEqual(findings, [])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_87_evaluate_fleet_low_only_exit_zero(self):
        fl = make_clean_fleet()
        fl["clusters"][0]["external_secrets_enabled"] = False  # LOW
        rc, findings, _ = evaluate_fleet(fl)
        self.assertEqual(rc, 0)
        self.assertEqual({f.rule_id for f in findings}, {"MCLS-019"})

    def test_88_evaluate_fleet_medium_exit_one(self):
        fl = make_clean_fleet()
        fl["clusters"][0]["token_max_ttl_seconds"] = 7200  # MEDIUM
        rc, findings, _ = evaluate_fleet(fl)
        self.assertEqual(rc, 1)
        self.assertEqual({f.rule_id for f in findings}, {"MCLS-014"})

    def test_89_evaluate_fleet_high_exit_one(self):
        fl = make_clean_fleet()
        fl["clusters"][0]["pss_enforce_level"] = "privileged"  # HIGH
        rc, _, _ = evaluate_fleet(fl)
        self.assertEqual(rc, 1)

    def test_90_evaluate_fleet_critical_exit_two_and_sarif_valid(self):
        fl = make_clean_fleet()
        fl["clusters"][0]["etcd_encryption_kms_v2"] = False
        fl["clusters"][0]["rbac_manifest"]["cluster_role_bindings"].append({
            "metadata": {"name": "rogue-admin"},
            "subjects": [{"kind": "ServiceAccount", "name": "ci", "namespace": "payments"}],
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
        })
        rc, findings, sarif = evaluate_fleet(fl)
        self.assertEqual(rc, 2)
        self.assertTrue(len(findings) >= 3)
        raw = json.dumps(sarif)
        parsed = json.loads(raw)
        self.assertEqual(parsed["runs"][0]["tool"]["driver"]["name"], "LaabeStudio-K8s-RBAC-MultiCluster-Auditor")

    def test_91_finding_to_dict_serializable(self):
        fl = make_clean_fleet()
        fl["clusters"][0]["anonymous_auth_enabled"] = True
        _, findings, _ = evaluate_fleet(fl)
        d = findings[0].to_dict()
        self.assertEqual(d["rule_id"], "MCLS-004")
        self.assertTrue(json.dumps(d))

    def test_92_synthesize_multi_namespace_isolation(self):
        events = [
            {"user": "system:serviceaccount:ns-a:svc", "verb": "get", "objectRef": {"apiGroup": "", "resource": "pods", "namespace": "ns-a"}, "responseStatus": {"code": 200}},
            {"user": "system:serviceaccount:ns-b:svc", "verb": "list", "objectRef": {"apiGroup": "apps", "resource": "deployments", "namespace": "ns-b"}, "responseStatus": {"code": 200}},
        ]
        res = synthesize_least_privilege_roles(events)
        self.assertEqual(len(res["roles"]), 2)
        self.assertEqual({r["metadata"]["namespace"] for r in res["roles"]}, {"ns-a", "ns-b"})


if __name__ == "__main__":
    unittest.main()
