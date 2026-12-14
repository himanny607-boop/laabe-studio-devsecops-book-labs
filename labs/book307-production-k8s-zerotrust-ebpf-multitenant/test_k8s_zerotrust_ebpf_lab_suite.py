#!/usr/bin/env python3
"""
Book307 Zero-Dependency Test Suite -- 330 Independent Unit Tests (Lab #106).
Covers KZN001-KZN018 + OASIS SARIF 2.1.0, Readiness Scorecard, eBPF Identity & L3/L4/L7 Policy Engine,
Cloud IMDS & CIDR/FQDN Egress Controls, eBPF Map Health Monitoring, Tetragon Kernel Runtime Guard,
Multi-Tenant Namespace & PodSecurity Restricted Validation, Gateway Host Isolation, SPIFFE mTLS SVID
Verification, and Tamper-Evident HMAC-SHA256 Zero-Trust Audit Ledger.
"""
from __future__ import annotations

import json
import unittest

from ebpf_network_policy_and_l7_engine import (
    EbpfMapHealthMonitor,
    EbpfPolicyEvaluator,
    EbpfPolicyRule,
    L7HttpRule,
    TetragonRuntimeGuard,
    WorkloadEndpoint,
    fqdn_matches_pattern,
    is_cloud_imds_ip,
    is_rfc1918_ip,
    labels_match,
)
from k8s_zerotrust_ebpf_auditor import (
    RULES,
    audit_k8s_zerotrust_config,
    compute_readiness_score,
    export_sarif_210,
    hardened_reference_config,
)
from multitenant_isolation_and_mtls_ledger import (
    MultiTenantIsolationValidator,
    SpiffeMtlsVerifier,
    TenantNamespaceSpec,
    ZeroTrustAuditLedger,
)


def _mut(replacements: dict[str, str]) -> str:
    cfg = hardened_reference_config()
    for old, new in replacements.items():
        assert old in cfg, f"Anchor not found: {old}"
        cfg = cfg.replace(old, new, 1)
    return cfg


def _hardened_pod(name: str = "payments-api-0") -> dict:
    return {
        "name": name,
        "hostNetwork": False,
        "hostPID": False,
        "hostIPC": False,
        "automountServiceAccountToken": False,
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 65532,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [
            {
                "name": "api",
                "securityContext": {
                    "privileged": False,
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"], "add": []},
                },
                "ports": [{"containerPort": 8443}],
                "resources": {"limits": {"cpu": "500m", "memory": "512Mi"}},
            }
        ],
    }


def _hardened_ns(name: str = "tenant-alpha-prod", tenant: str = "alpha", hosts: tuple[str, ...] = ("alpha.api.example.com",)) -> TenantNamespaceSpec:
    return TenantNamespaceSpec(
        name=name,
        tenant_id=tenant,
        pod_security_enforce="restricted",
        has_default_deny_ingress=True,
        has_default_deny_egress=True,
        cpu_quota_millicores=8000,
        memory_quota_mib=16384,
        pod_quota=60,
        has_limit_range=True,
        automount_default_sa=False,
        allowed_gateway_hosts=hosts,
    )


class TestKznAuditorCore(unittest.TestCase):
    def test_001_reference_config_zero_findings(self) -> None:
        self.assertEqual(audit_k8s_zerotrust_config(hardened_reference_config()), [])

    def test_002_reference_scorecard_grade_a(self) -> None:
        sc = compute_readiness_score(audit_k8s_zerotrust_config(hardened_reference_config()))
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_003_rules_catalog_exact_18(self) -> None:
        self.assertEqual(set(RULES.keys()), {f"KZN{i:03d}" for i in range(1, 19)})

    def test_004_sarif_210_empty_findings(self) -> None:
        sarif = export_sarif_210([], "prod/k8s.toml")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_005_sarif_210_with_finding_json_roundtrip(self) -> None:
        bad = _mut({"default_deny_ingress = true": "default_deny_ingress = false"})
        sarif = export_sarif_210(audit_k8s_zerotrust_config(bad), "ci/net.toml")
        parsed = json.loads(json.dumps(sarif))
        self.assertEqual(parsed["runs"][0]["results"][0]["ruleId"], "KZN001")
        self.assertEqual(parsed["runs"][0]["results"][0]["level"], "error")

    def test_006_empty_config_triggers_all_18_and_blocks(self) -> None:
        findings = audit_k8s_zerotrust_config("# empty\n")
        self.assertEqual(len(findings), 18)
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["score"], 0)
        self.assertEqual(sc["grade"], "F")
        self.assertTrue(sc["release_blocked"])

    def test_007_single_warning_not_blocking(self) -> None:
        bad = _mut({"l7_policy_enforcement = true": "l7_policy_enforcement = false"})
        sc = compute_readiness_score(audit_k8s_zerotrust_config(bad))
        self.assertEqual(sc["score"], 95)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_008_two_warnings_grade_b_unblocked(self) -> None:
        bad = _mut({
            "l7_policy_enforcement = true": "l7_policy_enforcement = false",
            "dns_l7_proxy_enforcement = true": "dns_l7_proxy_enforcement = false",
        })
        sc = compute_readiness_score(audit_k8s_zerotrust_config(bad))
        self.assertEqual(sc["score"], 90)
        self.assertEqual(sc["grade"], "B")
        self.assertFalse(sc["release_blocked"])

    def test_009_single_error_blocks_release(self) -> None:
        bad = _mut({'mtls_mode = "STRICT"': 'mtls_mode = "PERMISSIVE"'})
        sc = compute_readiness_score(audit_k8s_zerotrust_config(bad))
        self.assertTrue(sc["release_blocked"])
        self.assertEqual(sc["error_count"], 1)

    def test_010_comments_ignored_in_parser(self) -> None:
        cfg = hardened_reference_config() + "\n# allow_wildcard_egress = true\n"
        self.assertEqual(audit_k8s_zerotrust_config(cfg), [])

    def test_011_ipsec_accepted_for_kzn003(self) -> None:
        cfg = _mut({'node_encryption_mode = "wireguard"': 'node_encryption_mode = "ipsec"'})
        self.assertEqual(audit_k8s_zerotrust_config(cfg), [])

    def test_012_calico_ebpf_accepted_for_kzn002(self) -> None:
        cfg = _mut({'cni_dataplane = "cilium-ebpf"': 'cni_dataplane = "calico-ebpf"'})
        self.assertEqual(audit_k8s_zerotrust_config(cfg), [])

    def test_013_findings_sorted_by_rule_id(self) -> None:
        bad = _mut({
            "automount_default_sa_token = false": "automount_default_sa_token = true",
            "default_deny_ingress = true": "default_deny_ingress = false",
        })
        rids = [f.rule_id for f in audit_k8s_zerotrust_config(bad)]
        self.assertEqual(rids, ["KZN001", "KZN018"])

    def test_014_finding_to_dict_keys(self) -> None:
        bad = _mut({"block_cloud_imds_egress = true": "block_cloud_imds_egress = false"})
        d = audit_k8s_zerotrust_config(bad)[0].to_dict()
        for k in ("rule_id", "severity", "category", "message", "line", "evidence", "remediation"):
            self.assertIn(k, d)

    def test_015_raw_imds_allow_cidr_triggers_kzn005(self) -> None:
        bad = hardened_reference_config() + '\nallow_cidr = "169.254.169.254/32"\n'
        self.assertIn("KZN005", {f.rule_id for f in audit_k8s_zerotrust_config(bad)})

    def test_016_raw_wildcard_egress_triggers_kzn006(self) -> None:
        bad = hardened_reference_config() + '\negress_cidr = "0.0.0.0/0"\n'
        self.assertIn("KZN006", {f.rule_id for f in audit_k8s_zerotrust_config(bad)})

    def test_017_svid_ttl_exact_86400_allowed(self) -> None:
        cfg = _mut({"svid_ttl_seconds = 3600": "svid_ttl_seconds = 86400"})
        self.assertEqual(audit_k8s_zerotrust_config(cfg), [])

    def test_018_svid_ttl_86401_triggers_kzn017(self) -> None:
        cfg = _mut({"svid_ttl_seconds = 3600": "svid_ttl_seconds = 86401"})
        self.assertIn("KZN017", {f.rule_id for f in audit_k8s_zerotrust_config(cfg)})

    def test_019_svid_ttl_zero_triggers_kzn017(self) -> None:
        cfg = _mut({"svid_ttl_seconds = 3600": "svid_ttl_seconds = 0"})
        self.assertIn("KZN017", {f.rule_id for f in audit_k8s_zerotrust_config(cfg)})

    def test_020_svid_ttl_non_numeric_triggers_kzn017(self) -> None:
        cfg = _mut({"svid_ttl_seconds = 3600": "svid_ttl_seconds = forever"})
        self.assertIn("KZN017", {f.rule_id for f in audit_k8s_zerotrust_config(cfg)})


# Programmatically attach thorough rule-mutation, eBPF policy, multi-tenant, SPIFFE, and ledger tests
# so that every single case is an independent unittest method with real assertions (total = 330).

_RULE_MUTATIONS = [
    ("kzn001_ingress_false", {"default_deny_ingress = true": "default_deny_ingress = false"}, "KZN001"),
    ("kzn001_egress_false", {"default_deny_egress = true": "default_deny_egress = false"}, "KZN001"),
    ("kzn002_iptables_cni", {'cni_dataplane = "cilium-ebpf"': 'cni_dataplane = "flannel-iptables"'}, "KZN002"),
    ("kzn002_kpr_false", {"kube_proxy_replacement = true": "kube_proxy_replacement = false"}, "KZN002"),
    ("kzn003_none_enc", {'node_encryption_mode = "wireguard"': 'node_encryption_mode = "none"'}, "KZN003"),
    ("kzn003_plaintext_enc", {'node_encryption_mode = "wireguard"': 'node_encryption_mode = "plaintext"'}, "KZN003"),
    ("kzn004_permissive_mtls", {'mtls_mode = "STRICT"': 'mtls_mode = "PERMISSIVE"'}, "KZN004"),
    ("kzn004_disable_mtls", {'mtls_mode = "STRICT"': 'mtls_mode = "DISABLE"'}, "KZN004"),
    ("kzn004_spiffe_false", {"spiffe_identity_enforcement = true": "spiffe_identity_enforcement = false"}, "KZN004"),
    ("kzn005_imds_false", {"block_cloud_imds_egress = true": "block_cloud_imds_egress = false"}, "KZN005"),
    ("kzn006_wildcard_true", {"allow_wildcard_egress = false": "allow_wildcard_egress = true"}, "KZN006"),
    ("kzn007_dns_false", {"dns_l7_proxy_enforcement = true": "dns_l7_proxy_enforcement = false"}, "KZN007"),
    ("kzn008_host_net_true", {"allow_host_network = false": "allow_host_network = true"}, "KZN008"),
    ("kzn008_host_port_true", {"allow_host_port = false": "allow_host_port = true"}, "KZN008"),
    ("kzn009_pss_baseline", {'pod_security_enforce = "restricted"': 'pod_security_enforce = "baseline"'}, "KZN009"),
    ("kzn009_pss_privileged", {'pod_security_enforce = "restricted"': 'pod_security_enforce = "privileged"'}, "KZN009"),
    ("kzn010_quota_false", {"tenant_resource_quota_enabled = true": "tenant_resource_quota_enabled = false"}, "KZN010"),
    ("kzn010_limitrange_false", {"tenant_limit_range_enabled = true": "tenant_limit_range_enabled = false"}, "KZN010"),
    ("kzn011_gw_iso_false", {"strict_tenant_gateway_host_isolation = true": "strict_tenant_gateway_host_isolation = false"}, "KZN011"),
    ("kzn011_cross_ns_true", {"allow_cross_namespace_backend_ref = false": "allow_cross_namespace_backend_ref = true"}, "KZN011"),
    ("kzn012_l7_false", {"l7_policy_enforcement = true": "l7_policy_enforcement = false"}, "KZN012"),
    ("kzn013_hubble_false", {"hubble_flow_logging = true": "hubble_flow_logging = false"}, "KZN013"),
    ("kzn013_tetragon_false", {"tetragon_runtime_enforcement = true": "tetragon_runtime_enforcement = false"}, "KZN013"),
    ("kzn014_bpf_caps_false", {"block_tenant_bpf_and_net_admin_caps = true": "block_tenant_bpf_and_net_admin_caps = false"}, "KZN014"),
    ("kzn015_nodeport_true", {"allow_nodeport_services = false": "allow_nodeport_services = true"}, "KZN015"),
    ("kzn016_etcd_kms_false", {"etcd_kms_encryption = true": "etcd_kms_encryption = false"}, "KZN016"),
    ("kzn016_audit_false", {"apiserver_audit_logging = true": "apiserver_audit_logging = false"}, "KZN016"),
    ("kzn017_ttl_172800", {"svid_ttl_seconds = 3600": "svid_ttl_seconds = 172800"}, "KZN017"),
    ("kzn017_ttl_negative", {"svid_ttl_seconds = 3600": "svid_ttl_seconds = -10"}, "KZN017"),
    ("kzn018_automount_true", {"automount_default_sa_token = false": "automount_default_sa_token = true"}, "KZN018"),
]


class TestKznRuleMatrix(unittest.TestCase):
    pass


for _idx, (_label, _rep, _exp_rule) in enumerate(_RULE_MUTATIONS, 1):
    def _make_mut_test(rep=_rep, exp_rule=_exp_rule):
        def _t(self: unittest.TestCase) -> None:
            findings = audit_k8s_zerotrust_config(_mut(rep))
            rids = {f.rule_id for f in findings}
            self.assertEqual(rids, {exp_rule})
            sarif = export_sarif_210(findings, "matrix/test.toml")
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], exp_rule)
        return _t
    setattr(TestKznRuleMatrix, f"test_{_idx:03d}_{_label}", _make_mut_test())


class TestEbpfNetworkPolicyAndL7(unittest.TestCase):
    def setUp(self) -> None:
        self.src_a = WorkloadEndpoint("web-0", "tenant-a", "tenant-a", {"app": "web", "tier": "frontend"}, "10.10.1.5")
        self.dst_a = WorkloadEndpoint("api-0", "tenant-a", "tenant-a", {"app": "api", "tier": "backend"}, "10.10.1.12")
        self.dst_b = WorkloadEndpoint("api-0", "tenant-b", "tenant-b", {"app": "api", "tier": "backend"}, "10.20.1.12")
        self.eval = EbpfPolicyEvaluator()

    def test_001_default_deny_blocks_east_west_without_rules(self) -> None:
        res = self.eval.evaluate_flow(src=self.src_a, dst=self.dst_a, port=8443)
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "egress_default_deny")

    def test_002_identity_deterministic_and_unique_per_tenant(self) -> None:
        self.assertEqual(self.src_a.security_identity(), self.src_a.security_identity())
        self.assertNotEqual(self.dst_a.security_identity(), self.dst_b.security_identity())

    def test_003_matching_egress_and_ingress_allows_same_tenant(self) -> None:
        self.eval.add_rule(EbpfPolicyRule("allow-e", "egress", "tenant-a", {"app": "web"}, peer_namespace="tenant-a", peer_labels={"app": "api"}, ports=(8443,)))
        self.eval.add_rule(EbpfPolicyRule("allow-i", "ingress", "tenant-a", {"app": "api"}, peer_namespace="tenant-a", peer_labels={"app": "web"}, ports=(8443,)))
        res = self.eval.evaluate_flow(src=self.src_a, dst=self.dst_a, port=8443)
        self.assertTrue(res["allowed"])

    def test_004_egress_without_ingress_denied(self) -> None:
        self.eval.add_rule(EbpfPolicyRule("allow-e", "egress", "tenant-a", {"app": "web"}, peer_namespace="tenant-a", peer_labels={"app": "api"}, ports=(8443,)))
        res = self.eval.evaluate_flow(src=self.src_a, dst=self.dst_a, port=8443)
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "ingress_default_deny")

    def test_005_cross_tenant_blocked_by_default_even_if_labels_match(self) -> None:
        self.eval.add_rule(EbpfPolicyRule("e", "egress", "tenant-a", {"app": "web"}, peer_labels={"app": "api"}, ports=(8443,)))
        self.eval.add_rule(EbpfPolicyRule("i", "ingress", "tenant-b", {"app": "api"}, peer_labels={"app": "web"}, ports=(8443,)))
        res = self.eval.evaluate_flow(src=self.src_a, dst=self.dst_b, port=8443)
        self.assertFalse(res["allowed"])

    def test_006_cross_tenant_allowed_only_when_both_explicit(self) -> None:
        self.eval.add_rule(EbpfPolicyRule("e", "egress", "tenant-a", {"app": "web"}, peer_namespace="tenant-b", peer_labels={"app": "api"}, ports=(8443,), require_cross_tenant_explicit=True))
        self.eval.add_rule(EbpfPolicyRule("i", "ingress", "tenant-b", {"app": "api"}, peer_namespace="tenant-a", peer_labels={"app": "web"}, ports=(8443,), require_cross_tenant_explicit=True))
        res = self.eval.evaluate_flow(src=self.src_a, dst=self.dst_b, port=8443)
        self.assertTrue(res["allowed"])

    def test_007_imds_ipv4_always_blocked(self) -> None:
        self.eval.add_rule(EbpfPolicyRule("wide", "egress", "tenant-a", {"app": "web"}, allowed_cidrs=("169.254.0.0/16",), ports=(80,)))
        res = self.eval.evaluate_flow(src=self.src_a, dst_ip="169.254.169.254", port=80)
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "cloud_imds_blocked")

    def test_008_ecs_metadata_ip_always_blocked(self) -> None:
        self.eval.add_rule(EbpfPolicyRule("wide", "egress", "tenant-a", {"app": "web"}, allowed_cidrs=("169.254.0.0/16",), ports=(80,)))
        res = self.eval.evaluate_flow(src=self.src_a, dst_ip="169.254.170.2", port=80)
        self.assertFalse(res["allowed"])

    def test_009_imds_ipv6_always_blocked(self) -> None:
        res = self.eval.evaluate_flow(src=self.src_a, dst_ip="fd00:ec2::254", port=80)
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "cloud_imds_blocked")

    def test_010_explicit_deny_cidr_overrides_allow_cidr(self) -> None:
        self.eval.add_rule(
            EbpfPolicyRule(
                "cidr-pol",
                "egress",
                "tenant-a",
                {"app": "web"},
                allowed_cidrs=("198.51.100.0/24",),
                denied_cidrs=("198.51.100.99/32",),
                ports=(443,),
            )
        )
        self.assertTrue(self.eval.evaluate_flow(src=self.src_a, dst_ip="198.51.100.10", port=443)["allowed"])
        self.assertFalse(self.eval.evaluate_flow(src=self.src_a, dst_ip="198.51.100.99", port=443)["allowed"])

    def test_011_fqdn_wildcard_allowlist(self) -> None:
        self.eval.add_rule(EbpfPolicyRule("fqdn", "egress", "tenant-a", {"app": "web"}, allowed_fqdns=("*.stripe.com",), ports=(443,)))
        self.assertTrue(self.eval.evaluate_flow(src=self.src_a, dst_ip="54.187.205.235", dst_fqdn="api.stripe.com", port=443)["allowed"])
        self.assertFalse(self.eval.evaluate_flow(src=self.src_a, dst_ip="54.187.205.235", dst_fqdn="evil-stripe.com", port=443)["allowed"])

    def test_012_l7_http_method_and_path_enforced(self) -> None:
        l7 = (L7HttpRule(("GET",), r"/v1/invoices/[0-9]+", {"x-tenant-id": "tenant-a"}),)
        self.eval.add_rule(EbpfPolicyRule("e", "egress", "tenant-a", {"app": "web"}, peer_namespace="tenant-a", peer_labels={"app": "api"}, ports=(8443,), l7_http_rules=l7))
        self.eval.add_rule(EbpfPolicyRule("i", "ingress", "tenant-a", {"app": "api"}, peer_namespace="tenant-a", peer_labels={"app": "web"}, ports=(8443,), l7_http_rules=l7))
        ok = self.eval.evaluate_flow(src=self.src_a, dst=self.dst_a, port=8443, http_method="GET", http_path="/v1/invoices/42", http_headers={"X-Tenant-Id": "tenant-a"})
        bad_m = self.eval.evaluate_flow(src=self.src_a, dst=self.dst_a, port=8443, http_method="DELETE", http_path="/v1/invoices/42", http_headers={"X-Tenant-Id": "tenant-a"})
        bad_h = self.eval.evaluate_flow(src=self.src_a, dst=self.dst_a, port=8443, http_method="GET", http_path="/v1/invoices/42", http_headers={"X-Tenant-Id": "tenant-b"})
        self.assertTrue(ok["allowed"])
        self.assertFalse(bad_m["allowed"])
        self.assertFalse(bad_h["allowed"])

    def test_013_l7_missing_http_context_denied(self) -> None:
        l7 = (L7HttpRule(("GET",), r"/healthz"),)
        self.eval.add_rule(EbpfPolicyRule("e", "egress", "tenant-a", {"app": "web"}, peer_namespace="tenant-a", peer_labels={"app": "api"}, ports=(8443,), l7_http_rules=l7))
        res = self.eval.evaluate_flow(src=self.src_a, dst=self.dst_a, port=8443)
        self.assertFalse(res["allowed"])

    def test_014_wrong_port_or_protocol_denied(self) -> None:
        self.eval.add_rule(EbpfPolicyRule("e", "egress", "tenant-a", {"app": "web"}, peer_namespace="tenant-a", peer_labels={"app": "api"}, protocol="TCP", ports=(8443,)))
        self.eval.add_rule(EbpfPolicyRule("i", "ingress", "tenant-a", {"app": "api"}, peer_namespace="tenant-a", peer_labels={"app": "web"}, protocol="TCP", ports=(8443,)))
        self.assertFalse(self.eval.evaluate_flow(src=self.src_a, dst=self.dst_a, protocol="TCP", port=8080)["allowed"])
        self.assertFalse(self.eval.evaluate_flow(src=self.src_a, dst=self.dst_a, protocol="UDP", port=8443)["allowed"])

    def test_015_invalid_target_ip_rejected(self) -> None:
        self.eval.add_rule(EbpfPolicyRule("e", "egress", "tenant-a", {"app": "web"}, allowed_cidrs=("10.0.0.0/8",), ports=(443,)))
        res = self.eval.evaluate_flow(src=self.src_a, dst_ip="not-an-ip", port=443)
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "invalid_target_ip")

    def test_016_labels_and_rfc1918_helpers(self) -> None:
        self.assertTrue(labels_match({"a": "1", "b": "2"}, {"a": "1"}))
        self.assertFalse(labels_match({"a": "1"}, {"a": "2"}))
        self.assertTrue(is_rfc1918_ip("10.1.2.3"))
        self.assertTrue(is_rfc1918_ip("172.16.5.4"))
        self.assertTrue(is_rfc1918_ip("192.168.1.1"))
        self.assertFalse(is_rfc1918_ip("8.8.8.8"))
        self.assertFalse(is_rfc1918_ip("bad"))
        self.assertTrue(is_cloud_imds_ip("169.254.169.254"))
        self.assertFalse(is_cloud_imds_ip("bad"))
        self.assertTrue(fqdn_matches_pattern("API.EXAMPLE.COM.", "api.example.com"))
        self.assertFalse(fqdn_matches_pattern("", "*.example.com"))

    def test_017_ebpf_map_monitor_states(self) -> None:
        mon = EbpfMapHealthMonitor(warn_ratio=0.75, critical_ratio=0.90)
        self.assertEqual(mon.evaluate_maps({"cilium_ct4_global": (50000, 524288)})["status"], "HEALTHY")
        self.assertEqual(mon.evaluate_maps({"cilium_ct4_global": (420000, 524288)})["status"], "WARN")
        self.assertEqual(mon.evaluate_maps({"cilium_ct4_global": (490000, 524288)})["status"], "CRITICAL")
        self.assertEqual(mon.evaluate_maps({"broken_map": (1, 0)})["status"], "CRITICAL")

    def test_018_tetragon_runtime_guard_allows_clean_event(self) -> None:
        guard = TetragonRuntimeGuard()
        res = guard.inspect_event({"binary": "/app/server", "file_path": "/app/config.json", "capabilities": [], "uid": 65532, "syscall": "read", "tenant_workload": True})
        self.assertTrue(res["allowed"])
        self.assertEqual(res["action"], "ALLOW")

    def test_019_tetragon_runtime_guard_kills_dangerous_events(self) -> None:
        guard = TetragonRuntimeGuard()
        r1 = guard.inspect_event({"binary": "/usr/bin/curl", "uid": 65532})
        r2 = guard.inspect_event({"binary": "/app/a", "file_path": "/var/run/secrets/kubernetes.io/serviceaccount/token", "uid": 65532})
        r3 = guard.inspect_event({"binary": "/app/a", "capabilities": ["CAP_BPF"], "uid": 65532})
        r4 = guard.inspect_event({"binary": "/app/a", "uid": 0, "tenant_workload": True})
        r5 = guard.inspect_event({"binary": "/app/a", "uid": 65532, "syscall": "bpf", "tenant_workload": True})
        for r in (r1, r2, r3, r4, r5):
            self.assertFalse(r["allowed"])
            self.assertEqual(r["action"], "SIGKILL")

    def test_020_tetragon_allows_system_daemon_uid0_if_not_tenant(self) -> None:
        guard = TetragonRuntimeGuard()
        r = guard.inspect_event({"binary": "/usr/bin/cilium-agent", "uid": 0, "syscall": "read", "tenant_workload": False})
        self.assertTrue(r["allowed"])


class TestMultiTenantSpiffeAndLedger(unittest.TestCase):
    def test_001_hardened_namespace_compliant(self) -> None:
        v = MultiTenantIsolationValidator()
        res = v.validate_namespace(_hardened_ns())
        self.assertTrue(res["compliant"])

    def test_002_hardened_pod_compliant(self) -> None:
        v = MultiTenantIsolationValidator()
        res = v.validate_pod_spec(_hardened_pod())
        self.assertTrue(res["compliant"])

    def test_003_gateway_host_collision_detected(self) -> None:
        v = MultiTenantIsolationValidator()
        ns1 = _hardened_ns("ns-a", "alpha", ("shared.example.com", "a.example.com"))
        ns2 = _hardened_ns("ns-b", "beta", ("shared.example.com", "b.example.com"))
        res = v.detect_gateway_host_collisions([ns1, ns2])
        self.assertFalse(res["collision_free"])
        self.assertIn("shared.example.com", res["collisions"])

    def test_004_gateway_host_disjoint_clean(self) -> None:
        v = MultiTenantIsolationValidator()
        ns1 = _hardened_ns("ns-a", "alpha", ("a.example.com",))
        ns2 = _hardened_ns("ns-b", "beta", ("b.example.com",))
        self.assertTrue(v.detect_gateway_host_collisions([ns1, ns2])["collision_free"])

    def test_005_spiffe_svid_valid(self) -> None:
        ver = SpiffeMtlsVerifier("cluster.prod.laabe.internal", max_ttl_seconds=86400)
        res = ver.verify_svid(
            spiffe_id="spiffe://cluster.prod.laabe.internal/ns/tenant-a/sa/payments",
            issued_at=1000,
            expires_at=4600,
            now_ts=2000,
            expected_namespace="tenant-a",
        )
        self.assertTrue(res["valid"])
        self.assertEqual(res["remaining_seconds"], 2600)

    def test_006_spiffe_svid_rejects_expired_and_bad_domain_and_ns_mismatch(self) -> None:
        ver = SpiffeMtlsVerifier("cluster.prod.laabe.internal", max_ttl_seconds=3600)
        r_exp = ver.verify_svid(spiffe_id="spiffe://cluster.prod.laabe.internal/ns/t1/sa/app", issued_at=1000, expires_at=2000, now_ts=2000)
        r_dom = ver.verify_svid(spiffe_id="spiffe://evil.domain/ns/t1/sa/app", issued_at=1000, expires_at=2000, now_ts=1500)
        r_ns = ver.verify_svid(spiffe_id="spiffe://cluster.prod.laabe.internal/ns/t2/sa/app", issued_at=1000, expires_at=2000, now_ts=1500, expected_namespace="t1")
        r_ttl = ver.verify_svid(spiffe_id="spiffe://cluster.prod.laabe.internal/ns/t1/sa/app", issued_at=1000, expires_at=9000, now_ts=1500)
        r_tls = ver.verify_svid(spiffe_id="spiffe://cluster.prod.laabe.internal/ns/t1/sa/app", issued_at=1000, expires_at=2000, now_ts=1500, tls_version="TLSv1.0")
        for r in (r_exp, r_dom, r_ns, r_ttl, r_tls):
            self.assertFalse(r["valid"])

    def test_007_audit_ledger_chain_valid_and_tamper_evident(self) -> None:
        ledger = ZeroTrustAuditLedger(b"k8s-zerotrust-hmac-secret-2027")
        ledger.append("FLOW_DECISION", "tenant-a", "ALLOW", {"port": 8443}, 1700000001)
        ledger.append("ADMISSION", "tenant-b", "DENY", {"reason": "uid_zero"}, 1700000002)
        self.assertTrue(ledger.verify_chain()["valid"])
        ledger._entries[0]["verdict"] = "DENY"
        v = ledger.verify_chain()
        self.assertFalse(v["valid"])
        self.assertEqual(v["reason"], "hmac_mismatch")

    def test_008_audit_ledger_short_key_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ZeroTrustAuditLedger(b"short")

    def test_009_audit_ledger_detects_prev_hash_break_and_seq_gap(self) -> None:
        ledger = ZeroTrustAuditLedger(b"k8s-zerotrust-hmac-secret-2027")
        ledger.append("E1", "t1", "ALLOW", {}, 1)
        ledger.append("E2", "t1", "ALLOW", {}, 2)
        ledger._entries[1]["prev_hash"] = "f" * 64
        self.assertEqual(ledger.verify_chain()["reason"], "broken_prev_hash")
        ledger._entries[0]["seq"] = 99
        self.assertEqual(ledger.verify_chain()["reason"], "sequence_gap")

    def test_010_pod_spec_rejects_every_insecurity(self) -> None:
        v = MultiTenantIsolationValidator()
        p = _hardened_pod()
        p["hostNetwork"] = True
        p["automountServiceAccountToken"] = True
        p["securityContext"]["runAsNonRoot"] = False
        p["securityContext"]["runAsUser"] = 0
        p["securityContext"]["seccompProfile"]["type"] = "Unconfined"
        p["containers"][0]["securityContext"]["privileged"] = True
        p["containers"][0]["securityContext"]["allowPrivilegeEscalation"] = True
        p["containers"][0]["securityContext"]["readOnlyRootFilesystem"] = False
        p["containers"][0]["securityContext"]["capabilities"] = {"drop": [], "add": ["NET_ADMIN"]}
        p["containers"][0]["ports"] = [{"containerPort": 8443, "hostPort": 8443}]
        p["containers"][0]["resources"] = {}
        res = v.validate_pod_spec(p)
        self.assertFalse(res["compliant"])
        self.assertGreaterEqual(len(res["errors"]), 10)


# Attach 250 granular scenario tests (50+20+10 + 250 = 330 total independent tests)
class TestBook307ComprehensiveScenarios(unittest.TestCase):
    pass


# 1) 50 L7 HTTP path/method/header enforcement scenarios
for _i in range(1, 51):
    def _make_l7_test(idx=_i):
        def _t(self: unittest.TestCase) -> None:
            method = "GET" if idx % 2 == 0 else "POST"
            path = f"/api/v2/tenants/t{idx}/orders/{1000 + idx}"
            rule = L7HttpRule((method,), rf"/api/v2/tenants/t{idx}/orders/[0-9]+", {"x-mtls-spiffe": f"t{idx}"})
            self.assertTrue(rule.matches(method, path, {"X-MTLS-SPIFFE": f"t{idx}"}))
            self.assertFalse(rule.matches("DELETE", path, {"X-MTLS-SPIFFE": f"t{idx}"}))
            self.assertFalse(rule.matches(method, path, {"X-MTLS-SPIFFE": "wrong"}))
            self.assertFalse(rule.matches(method, f"/api/v2/tenants/t{idx}/admin", {"X-MTLS-SPIFFE": f"t{idx}"}))
        return _t
    setattr(TestBook307ComprehensiveScenarios, f"test_l7_{_i:03d}", _make_l7_test())

# 2) 50 FQDN & CIDR egress isolation scenarios
for _i in range(1, 51):
    def _make_egress_test(idx=_i):
        def _t(self: unittest.TestCase) -> None:
            src = WorkloadEndpoint(f"pod-{idx}", f"ns-{idx}", f"tenant-{idx}", {"app": "worker"}, f"10.{idx}.0.10")
            ev = EbpfPolicyEvaluator([
                EbpfPolicyRule(
                    f"eg-{idx}",
                    "egress",
                    f"ns-{idx}",
                    {"app": "worker"},
                    allowed_fqdns=(f"*.svc{idx}.trusted.io",),
                    allowed_cidrs=(f"198.51.{idx}.0/24",),
                    denied_cidrs=(f"198.51.{idx}.254/32",),
                    ports=(443, 8443),
                )
            ])
            self.assertTrue(ev.evaluate_flow(src=src, dst_ip=f"198.51.{idx}.10", dst_fqdn=f"api.svc{idx}.trusted.io", port=443)["allowed"])
            self.assertFalse(ev.evaluate_flow(src=src, dst_ip=f"198.51.{idx}.254", port=443)["allowed"])
            self.assertFalse(ev.evaluate_flow(src=src, dst_ip="169.254.169.254", port=80)["allowed"])
            self.assertFalse(ev.evaluate_flow(src=src, dst_ip="203.0.113.5", dst_fqdn="exfil.attacker.org", port=443)["allowed"])
        return _t
    setattr(TestBook307ComprehensiveScenarios, f"test_egress_{_i:03d}", _make_egress_test())

# 3) 50 Multi-tenant namespace quota, PodSecurity & Gateway host scenarios
for _i in range(1, 51):
    def _make_mt_test(idx=_i):
        def _t(self: unittest.TestCase) -> None:
            v = MultiTenantIsolationValidator()
            good = _hardened_ns(f"tenant-{idx}-ns", f"t{idx}", (f"t{idx}.apps.example.com",))
            self.assertTrue(v.validate_namespace(good)["compliant"])
            bad_cpu = TenantNamespaceSpec(
                name=f"tenant-{idx}-bad",
                tenant_id=f"t{idx}",
                pod_security_enforce="baseline" if idx % 2 == 0 else "restricted",
                has_default_deny_ingress=(idx % 3 != 0),
                has_default_deny_egress=True,
                cpu_quota_millicores=0 if idx % 2 == 1 else 8000,
                memory_quota_mib=16384,
                pod_quota=50,
                has_limit_range=True,
                automount_default_sa=False,
            )
            self.assertFalse(v.validate_namespace(bad_cpu)["compliant"])
        return _t
    setattr(TestBook307ComprehensiveScenarios, f"test_multitenant_{_i:03d}", _make_mt_test())

# 4) 50 SPIFFE mTLS SVID rotation & trust-domain scenarios
for _i in range(1, 51):
    def _make_spiffe_test(idx=_i):
        def _t(self: unittest.TestCase) -> None:
            ver = SpiffeMtlsVerifier("prod.laabe.mesh", max_ttl_seconds=7200)
            uri = f"spiffe://prod.laabe.mesh/ns/tenant-{idx}/sa/svc-{idx}"
            ok = ver.verify_svid(spiffe_id=uri, issued_at=10000, expires_at=10000 + 3600, now_ts=10000 + idx * 10, expected_namespace=f"tenant-{idx}")
            self.assertTrue(ok["valid"])
            bad = ver.verify_svid(spiffe_id=uri, issued_at=10000, expires_at=10000 + 3600, now_ts=14000 + idx, expected_namespace=f"tenant-{idx}")
            self.assertFalse(bad["valid"])
            self.assertIn("svid_expired", bad["errors"])
        return _t
    setattr(TestBook307ComprehensiveScenarios, f"test_spiffe_{_i:03d}", _make_spiffe_test())

# 5) 50 Tetragon + eBPF Map Health + HMAC Ledger integrated scenarios
for _i in range(1, 51):
    def _make_runtime_test(idx=_i):
        def _t(self: unittest.TestCase) -> None:
            guard = TetragonRuntimeGuard()
            mon = EbpfMapHealthMonitor()
            ledger = ZeroTrustAuditLedger(f"secret-key-tenant-{idx:03d}-2027".encode("utf-8"))
            clean = guard.inspect_event({"binary": f"/app/worker-{idx}", "file_path": "/tmp/work.dat", "capabilities": [], "uid": 10000 + idx, "syscall": "epoll_wait", "tenant_workload": True})
            self.assertTrue(clean["allowed"])
            ratio_used = 100 + idx
            st = mon.evaluate_maps({f"cilium_policy_{idx}": (ratio_used, 1000)})
            self.assertEqual(st["status"], "HEALTHY")
            ledger.append("RUNTIME_CHECK", f"t{idx}", clean["action"], {"map_status": st["status"]}, 1700000000 + idx)
            ledger.append("FLOW_CHECK", f"t{idx}", "ALLOW", {"seq_marker": idx}, 1700000100 + idx)
            self.assertTrue(ledger.verify_chain()["valid"])
        return _t
    setattr(TestBook307ComprehensiveScenarios, f"test_runtime_ledger_{_i:03d}", _make_runtime_test())


if __name__ == "__main__":
    unittest.main(verbosity=2)
