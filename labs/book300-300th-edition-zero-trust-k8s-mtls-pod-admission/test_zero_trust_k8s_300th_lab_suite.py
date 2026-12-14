#!/usr/bin/env python3
"""
Book300 (300th Edition Commemorative Lab #103) Zero-Dependency Test Suite -- 314 Independent Unit Tests.
Covers K8S001-K8S018 + SARIF 2.1.0, SPIFFE X.509 SVID Issuance/Verification/Revocation,
STRICT mTLS L7 AuthZ, Proactive SVID Rotation, Default-Deny NetworkPolicy Simulation,
IMDS SSRF & Egress DNS Firewall, Pod Security Admission (Restricted), ValidatingAdmissionPolicy,
RBAC Privilege-Escalation Analysis, and HMAC-SHA256 Tamper-Evident Security Audit Chains.
"""
from __future__ import annotations

import json
import unittest

from pod_admission_and_rbac_governance_engine import (
    K8sSecurityAuditChain,
    PodSecurityAdmissionEngine,
    RBACLeastPrivilegeAnalyzer,
    ValidatingAdmissionPolicyEvaluator,
)
from spiffe_mtls_and_network_policy_engine import (
    EgressDNSPolicyFirewall,
    MTLSCertificateRotationEngine,
    SPIFFEWorkloadIdentityVerifier,
    SVIDCertificate,
    ZeroTrustNetworkPolicySimulator,
)
from zero_trust_k8s_security_auditor import (
    RULES_META,
    audit_k8s_manifest,
    compute_readiness_score,
    export_sarif_210,
    hardened_reference_manifest,
)


def _mut(replacements: dict[str, str]) -> str:
    cfg = hardened_reference_manifest()
    for old, new in replacements.items():
        assert old in cfg, f"Missing anchor {old}"
        cfg = cfg.replace(old, new, 1)
    return cfg


def _clean_pod_spec() -> dict:
    return {
        "hostNetwork": False,
        "hostPID": False,
        "hostIPC": False,
        "volumes": [{"name": "tmp", "emptyDir": {}}],
        "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "seccompProfile": "RuntimeDefault"},
        "containers": [
            {
                "name": "api",
                "securityContext": {
                    "privileged": False,
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities_drop": ["ALL"],
                    "capabilities_add": [],
                },
            }
        ],
    }


def _clean_vap_workload() -> dict:
    return {
        "automountServiceAccountToken": False,
        "labels": {"app.kubernetes.io/name": "payments-api", "owner": "secops", "tier": "backend"},
        "containers": [
            {
                "name": "api",
                "image": "ghcr.io/laabe-prod/payments@sha256:" + "a" * 64,
                "cosign_verified": True,
                "resources": {"cpu_limit": "500m", "memory_limit": "512Mi"},
            }
        ],
    }


class TestK8sStaticAuditorAndSARIF(unittest.TestCase):
    def test_001_hardened_reference_zero_findings(self) -> None:
        findings = audit_k8s_manifest(hardened_reference_manifest(), "prod/deploy.yaml")
        self.assertEqual(findings, [])
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_002_rules_meta_complete_18(self) -> None:
        self.assertEqual(len(RULES_META), 18)
        for i in range(1, 19):
            self.assertIn(f"K8S{i:03d}", RULES_META)

    def test_003_sarif_210_schema_valid(self) -> None:
        bad = _mut({"privileged: false": "privileged: true", "mode: STRICT": "mode: PERMISSIVE"})
        findings = audit_k8s_manifest(bad, "bad/deploy.yaml")
        sarif = export_sarif_210(findings, "bad/deploy.yaml")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        rids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        self.assertIn("K8S001", rids)
        self.assertIn("K8S012", rids)
        json.dumps(sarif)

    def test_004_empty_manifest_blocks_release(self) -> None:
        findings = audit_k8s_manifest("", "empty.yaml")
        sc = compute_readiness_score(findings)
        self.assertTrue(sc["release_blocked"])
        self.assertEqual(sc["grade"], "F")
        self.assertGreaterEqual(len(findings), 12)

    def test_005_k8s001_privileged_true(self) -> None:
        cfg = _mut({"privileged: false": "privileged: true"})
        self.assertIn("K8S001", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_006_k8s001_allow_priv_escalation(self) -> None:
        cfg = _mut({"allowPrivilegeEscalation: false": "allowPrivilegeEscalation: true"})
        self.assertIn("K8S001", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_007_k8s002_run_as_non_root_false(self) -> None:
        cfg = _mut({"runAsNonRoot: true": "runAsNonRoot: false"})
        self.assertIn("K8S002", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_008_k8s002_run_as_uid_zero(self) -> None:
        cfg = _mut({"runAsUser: 10001": "runAsUser: 0"})
        self.assertIn("K8S002", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_009_k8s003_writable_root_fs(self) -> None:
        cfg = _mut({"readOnlyRootFilesystem: true": "readOnlyRootFilesystem: false"})
        self.assertIn("K8S003", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_010_k8s004_missing_drop_all(self) -> None:
        cfg = _mut({'drop: ["ALL"]': 'drop: ["NET_BIND_SERVICE"]'})
        self.assertIn("K8S004", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_011_k8s004_sys_admin_added(self) -> None:
        cfg = hardened_reference_manifest() + "\nadd: [SYS_ADMIN]\n"
        self.assertIn("K8S004", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_012_k8s005_host_network_true(self) -> None:
        cfg = _mut({"hostNetwork: false": "hostNetwork: true"})
        self.assertIn("K8S005", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_013_k8s005_host_pid_true(self) -> None:
        cfg = _mut({"hostPID: false": "hostPID: true"})
        self.assertIn("K8S005", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_014_k8s005_host_ipc_true(self) -> None:
        cfg = _mut({"hostIPC: false": "hostIPC: true"})
        self.assertIn("K8S005", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_015_k8s006_docker_sock_hostpath(self) -> None:
        cfg = hardened_reference_manifest() + "\nhostPath:\n  path: /var/run/docker.sock\n"
        self.assertIn("K8S006", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_016_k8s007_seccomp_unconfined(self) -> None:
        cfg = _mut({"type: RuntimeDefault": "type: Unconfined"})
        self.assertIn("K8S007", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_017_k8s008_latest_tag(self) -> None:
        cfg = _mut({
            "ghcr.io/laabe-prod/payments-api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": "ghcr.io/laabe-prod/payments-api:latest"
        })
        self.assertIn("K8S008", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_018_k8s009_automount_sa_true(self) -> None:
        cfg = _mut({"automountServiceAccountToken: false": "automountServiceAccountToken: true"})
        self.assertIn("K8S009", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_019_k8s010_cluster_admin(self) -> None:
        cfg = hardened_reference_manifest() + "\nroleRef:\n  name: cluster-admin\n"
        self.assertIn("K8S010", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_020_k8s010_wildcard_verbs(self) -> None:
        cfg = _mut({'verbs: ["get", "list"]': 'verbs: ["*"]'})
        self.assertIn("K8S010", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_021_k8s011_missing_network_policy(self) -> None:
        cfg = _mut({"kind: NetworkPolicy": "kind: ConfigMap"})
        self.assertIn("K8S011", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_022_k8s012_mtls_permissive(self) -> None:
        cfg = _mut({"mode: STRICT": "mode: PERMISSIVE"})
        self.assertIn("K8S012", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_023_k8s012_mtls_disable(self) -> None:
        cfg = _mut({"mode: STRICT": "mode: DISABLE"})
        self.assertIn("K8S012", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_024_k8s013_psa_baseline_instead_of_restricted(self) -> None:
        cfg = _mut({"pod-security.kubernetes.io/enforce: restricted": "pod-security.kubernetes.io/enforce: baseline"})
        self.assertIn("K8S013", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_025_k8s014_vap_failure_ignore(self) -> None:
        cfg = _mut({"failurePolicy: Fail": "failurePolicy: Ignore"})
        self.assertIn("K8S014", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_026_k8s015_missing_limits(self) -> None:
        cfg = _mut({"limits:": "# no limits"})
        self.assertIn("K8S015", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_027_k8s016_plaintext_aws_key(self) -> None:
        cfg = hardened_reference_manifest() + '\n  value: "AKIAIOSFODNN7EXAMPLE"\n'
        self.assertIn("K8S016", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_028_k8s016_plaintext_sk_secret(self) -> None:
        cfg = hardened_reference_manifest() + '\n  value: "sk-live-secret-token-99999"\n'
        self.assertIn("K8S016", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_029_k8s017_etcd_encryption_false(self) -> None:
        cfg = _mut({"etcd_encryption_at_rest: true": "etcd_encryption_at_rest: false"})
        self.assertIn("K8S017", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_030_k8s018_svid_ttl_over_24h(self) -> None:
        cfg = _mut({"svid_ttl_hours: 1": "svid_ttl_hours: 72"})
        self.assertIn("K8S018", {f.rule_id for f in audit_k8s_manifest(cfg)})

    def test_031_k8s018_audit_logging_off(self) -> None:
        cfg = _mut({"api_audit_logging: true": "api_audit_logging: false"})
        self.assertIn("K8S018", {f.rule_id for f in audit_k8s_manifest(cfg)})


class TestSPIFFEMTLSAndNetworkPolicy(unittest.TestCase):
    def test_032_spiffe_issue_and_verify_pass(self) -> None:
        ver = SPIFFEWorkloadIdentityVerifier("prod.laabe.internal", b"spire-root-ca-secret-2027", max_ttl_seconds=3600)
        cert = ver.issue_svid("payments", "checkout-api", now_epoch=1750000000, ttl_seconds=1800)
        res = ver.verify_svid(cert, now_epoch=1750000600)
        self.assertTrue(res["verified"])
        self.assertEqual(res["namespace"], "payments")
        self.assertEqual(res["service_account"], "checkout-api")

    def test_033_spiffe_expired_svid_rejected(self) -> None:
        ver = SPIFFEWorkloadIdentityVerifier("prod.laabe.internal", b"spire-root-ca-secret-2027")
        cert = ver.issue_svid("payments", "checkout-api", now_epoch=1750000000, ttl_seconds=600)
        res = ver.verify_svid(cert, now_epoch=1750000900)
        self.assertFalse(res["verified"])
        self.assertIn("SVID_EXPIRED", res["reasons"])

    def test_034_spiffe_revoked_svid_rejected(self) -> None:
        ver = SPIFFEWorkloadIdentityVerifier("prod.laabe.internal", b"spire-root-ca-secret-2027")
        cert = ver.issue_svid("payments", "checkout-api", now_epoch=1750000000, ttl_seconds=1800)
        ver.revoke(cert.serial)
        res = ver.verify_svid(cert, now_epoch=1750000100)
        self.assertFalse(res["verified"])
        self.assertIn("SVID_REVOKED", res["reasons"])

    def test_035_spiffe_wrong_trust_domain_rejected(self) -> None:
        ver_a = SPIFFEWorkloadIdentityVerifier("prod.laabe.internal", b"spire-root-ca-secret-2027")
        ver_b = SPIFFEWorkloadIdentityVerifier("staging.laabe.internal", b"spire-root-ca-secret-2027")
        cert = ver_b.issue_svid("payments", "checkout-api", now_epoch=1750000000, ttl_seconds=1800)
        res = ver_a.verify_svid(cert, now_epoch=1750000100)
        self.assertFalse(res["verified"])
        self.assertIn("UNTRUSTED_SPIFFE_DOMAIN", res["reasons"])

    def test_036_spiffe_tls12_downgrade_rejected(self) -> None:
        ver = SPIFFEWorkloadIdentityVerifier("prod.laabe.internal", b"spire-root-ca-secret-2027")
        cert = ver.issue_svid("payments", "api", 1750000000, 1800)
        downgraded = SVIDCertificate(cert.spiffe_id, cert.serial, cert.issued_at, cert.expires_at, "TLSv1.2", cert.signature)
        res = ver.verify_svid(downgraded, 1750000100)
        self.assertFalse(res["verified"])
        self.assertIn("TLS_VERSION_BELOW_1_3", res["reasons"])

    def test_037_mtls_strict_l7_authz_allow_and_deny(self) -> None:
        ver = SPIFFEWorkloadIdentityVerifier("prod.laabe.internal", b"spire-root-ca-secret-2027")
        c_ok = ver.issue_svid("frontend", "gateway", 1750000000, 1800)
        c_rogue = ver.issue_svid("dev", "debug-pod", 1750000000, 1800)
        srv = ver.issue_svid("payments", "ledger", 1750000000, 1800)
        allowlist = {c_ok.spiffe_id}
        self.assertTrue(ver.authorize_mtls_call(c_ok, srv, allowlist, 1750000100, "STRICT")["allowed"])
        self.assertFalse(ver.authorize_mtls_call(c_rogue, srv, allowlist, 1750000100, "STRICT")["allowed"])
        self.assertFalse(ver.authorize_mtls_call(c_ok, srv, allowlist, 1750000100, "PERMISSIVE")["allowed"])

    def test_038_mtls_rotation_states(self) -> None:
        ver = SPIFFEWorkloadIdentityVerifier("prod.laabe.internal", b"spire-root-ca-secret-2027")
        rot = MTLSCertificateRotationEngine(rotate_fraction=0.50)
        cert = ver.issue_svid("payments", "api", 1000, 1000)
        self.assertEqual(rot.evaluate_rotation(cert, 1200)["state"], "HEALTHY")
        self.assertEqual(rot.evaluate_rotation(cert, 1600)["state"], "ROTATION_DUE")
        self.assertEqual(rot.evaluate_rotation(cert, 2001)["state"], "EXPIRED_CRITICAL")

    def test_039_netpol_default_deny_blocks_unlisted_flow(self) -> None:
        sim = ZeroTrustNetworkPolicySimulator()
        res = sim.evaluate_flow("frontend", "web", "payments", "db", 5432)
        self.assertFalse(res["allowed"])
        self.assertEqual(res["reason"], "DENIED_EGRESS_AND_INGRESS")

    def test_040_netpol_requires_both_egress_and_ingress(self) -> None:
        sim = ZeroTrustNetworkPolicySimulator()
        sim.add_allow_rule("EGRESS", "frontend", "web", "payments", "api", 8443)
        only_eg = sim.evaluate_flow("frontend", "web", "payments", "api", 8443)
        self.assertFalse(only_eg["allowed"])
        self.assertEqual(only_eg["reason"], "DENIED_INGRESS_POLICY")
        sim.add_allow_rule("INGRESS", "frontend", "web", "payments", "api", 8443)
        both = sim.evaluate_flow("frontend", "web", "payments", "api", 8443)
        self.assertTrue(both["allowed"])

    def test_041_egress_firewall_blocks_imds_ssrf(self) -> None:
        fw = EgressDNSPolicyFirewall({"api.stripe.com", "kms.us-east-1.amazonaws.com"})
        self.assertFalse(fw.check_egress("169.254.169.254", 443)["allowed"])
        self.assertEqual(fw.check_egress("169.254.169.254", 80)["reason"], "BLOCKED_IMDS_SSRF_ENDPOINT")

    def test_042_egress_firewall_allows_tls_allowlisted_fqdn(self) -> None:
        fw = EgressDNSPolicyFirewall({"api.stripe.com"})
        self.assertTrue(fw.check_egress("api.stripe.com", 443)["allowed"])
        self.assertFalse(fw.check_egress("api.stripe.com", 80)["allowed"])
        self.assertFalse(fw.check_egress("exfil.attacker.invalid", 443)["allowed"])


class TestPodAdmissionRBACAndAuditChain(unittest.TestCase):
    def test_043_psa_restricted_clean_pod_admitted(self) -> None:
        psa = PodSecurityAdmissionEngine()
        res = psa.evaluate_pod(_clean_pod_spec(), "restricted")
        self.assertTrue(res["admitted"])
        self.assertEqual(res["violations"], [])

    def test_044_psa_restricted_blocks_privileged_and_hostpath(self) -> None:
        psa = PodSecurityAdmissionEngine()
        pod = _clean_pod_spec()
        pod["volumes"] = [{"name": "sock", "hostPath": {"path": "/var/run/docker.sock"}}]
        pod["containers"][0]["securityContext"]["privileged"] = True
        res = psa.evaluate_pod(pod, "restricted")
        self.assertFalse(res["admitted"])
        self.assertIn("BASELINE_FORBIDS_HOSTPATH", res["violations"])
        self.assertIn("api:PRIVILEGED_FORBIDDEN", res["violations"])

    def test_045_psa_restricted_requires_seccomp_and_drop_all(self) -> None:
        psa = PodSecurityAdmissionEngine()
        pod = _clean_pod_spec()
        pod["securityContext"]["seccompProfile"] = "Unconfined"
        pod["containers"][0]["securityContext"]["capabilities_drop"] = []
        res = psa.evaluate_pod(pod, "restricted")
        self.assertFalse(res["admitted"])
        self.assertIn("api:SECCOMP_RUNTIMEDEFAULT_REQUIRED", res["violations"])
        self.assertIn("api:MUST_DROP_ALL_CAPABILITIES", res["violations"])

    def test_046_vap_clean_workload_admitted(self) -> None:
        vap = ValidatingAdmissionPolicyEvaluator({"ghcr.io"})
        res = vap.evaluate_workload(_clean_vap_workload())
        self.assertTrue(res["admitted"])
        self.assertEqual(res["denies"], [])

    def test_047_vap_blocks_unpinned_unsigned_untrusted(self) -> None:
        vap = ValidatingAdmissionPolicyEvaluator({"ghcr.io"})
        wl = _clean_vap_workload()
        wl["automountServiceAccountToken"] = True
        wl["containers"][0]["image"] = "docker.io/random/app:latest"
        wl["containers"][0]["cosign_verified"] = False
        res = vap.evaluate_workload(wl)
        self.assertFalse(res["admitted"])
        self.assertGreaterEqual(len(res["denies"]), 3)

    def test_048_rbac_least_privilege_compliant(self) -> None:
        ana = RBACLeastPrivilegeAnalyzer()
        res = ana.analyze_binding("system:serviceaccount:payments:api", "Role", "payments-reader", [{"verbs": ["get", "list"], "resources": ["configmaps"]}])
        self.assertTrue(res["compliant"])
        self.assertEqual(res["risk_level"], "LOW")

    def test_049_rbac_detects_cluster_admin_and_escalation(self) -> None:
        ana = RBACLeastPrivilegeAnalyzer()
        res = ana.analyze_binding(
            "system:serviceaccount:payments:api",
            "ClusterRole",
            "cluster-admin",
            [{"verbs": ["impersonate", "*"], "resources": ["secrets", "pods/exec", "nodes/proxy"]}],
        )
        self.assertFalse(res["compliant"])
        self.assertEqual(res["risk_level"], "CRITICAL")
        self.assertIn("CLUSTER_ADMIN_BINDING_CRITICAL", res["findings"])
        self.assertIn("PODS_EXEC_SHELL_ACCESS", res["findings"])
        self.assertIn("KUBELET_NODES_PROXY_ACCESS", res["findings"])

    def test_050_audit_chain_verify_and_tamper_detect(self) -> None:
        ch = K8sSecurityAuditChain(b"k8s-300th-audit-signing-key-2027")
        ch.append("PSA_ADMITTED", "prod-us-east-1", {"pod": "payments-api"}, 1750000001)
        ch.append("MTLS_ROTATED", "prod-us-east-1", {"spiffe": "spiffe://prod/ns/pay/sa/api"}, 1750000002)
        ok, msg = ch.verify()
        self.assertTrue(ok)
        self.assertEqual(msg, "VERIFIED_2_ENTRIES")
        ch._entries[1]["payload"]["spiffe"] = "tampered"
        ok2, msg2 = ch.verify()
        self.assertFalse(ok2)
        self.assertIn("HMAC_TAMPERED", msg2)

    def test_051_short_keys_raise_value_error(self) -> None:
        with self.assertRaises(ValueError):
            SPIFFEWorkloadIdentityVerifier("prod.local", b"short")
        with self.assertRaises(ValueError):
            K8sSecurityAuditChain(b"short")

    def test_052_spiffe_bad_ttl_raises(self) -> None:
        ver = SPIFFEWorkloadIdentityVerifier("prod.laabe.internal", b"spire-root-ca-secret-2027", max_ttl_seconds=3600)
        with self.assertRaises(ValueError):
            ver.issue_svid("payments", "api", 1750000000, ttl_seconds=7200)


def _register_parametric_tests() -> None:
    # 53..96: 44 Static rule & SARIF 2.1.0 sweeps across K8S001-K8S018
    rule_muts = [
        ("K8S001", {"privileged: false": "privileged: true"}),
        ("K8S002", {"runAsNonRoot: true": "runAsNonRoot: false"}),
        ("K8S003", {"readOnlyRootFilesystem: true": "readOnlyRootFilesystem: false"}),
        ("K8S004", {'drop: ["ALL"]': 'drop: ["CHOWN"]'}),
        ("K8S005", {"hostNetwork: false": "hostNetwork: true"}),
        ("K8S005", {"hostPID: false": "hostPID: true"}),
        ("K8S007", {"type: RuntimeDefault": "type: Unconfined"}),
        ("K8S008", {"ghcr.io/laabe-prod/payments-api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": "ghcr.io/laabe-prod/payments-api:v1"}),
        ("K8S009", {"automountServiceAccountToken: false": "automountServiceAccountToken: true"}),
        ("K8S010", {'resources: ["configmaps"]': 'resources: ["*"]'}),
        ("K8S011", {"kind: NetworkPolicy": "kind: Service"}),
        ("K8S012", {"mode: STRICT": "mode: PERMISSIVE"}),
        ("K8S013", {"pod-security.kubernetes.io/enforce: restricted": "pod-security.kubernetes.io/enforce: privileged"}),
        ("K8S014", {"failurePolicy: Fail": "failurePolicy: Ignore"}),
        ("K8S015", {"requests:": "# omitted"}),
        ("K8S017", {"kms_v2_enabled: true": "kms_v2_enabled: false"}),
        ("K8S018", {"svid_ttl_hours: 1": "svid_ttl_hours: 48"}),
        ("K8S018", {"api_audit_logging: true": "api_audit_logging: false"}),
    ]
    for idx in range(1, 45):
        rid, mdict = rule_muts[(idx - 1) % len(rule_muts)]

        def _mk_r(r=rid, m=mdict, n=idx):
            def _t(self: unittest.TestCase) -> None:
                cfg = _mut(m)
                findings = audit_k8s_manifest(cfg, f"cluster{n}/deploy.yaml")
                self.assertIn(r, {f.rule_id for f in findings})
                sarif = export_sarif_210(findings, f"cluster{n}/deploy.yaml")
                self.assertEqual(sarif["version"], "2.1.0")
                self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)
            return _t

        setattr(TestK8sStaticAuditorAndSARIF, f"test_{52 + idx:03d}_k8s_rule_sarif_{idx:02d}", _mk_r())

    # 97..146: 50 SPIFFE SVID issuance, verification & rotation sweeps
    for idx in range(1, 51):
        def _mk_svid(i=idx):
            def _t(self: unittest.TestCase) -> None:
                ver = SPIFFEWorkloadIdentityVerifier("prod.laabe.internal", f"spire-ca-key-300th-{i:04d}".encode("utf-8"), max_ttl_seconds=3600)
                rot = MTLSCertificateRotationEngine(rotate_fraction=0.5)
                ttl = 600 + (i % 5) * 600
                base = 1760000000 + i * 100
                cert = ver.issue_svid(f"ns-{i}", f"svc-{i}", base, ttl)
                self.assertTrue(ver.verify_svid(cert, base + 60)["verified"])
                self.assertEqual(rot.evaluate_rotation(cert, base + int(ttl * 0.6))["state"], "ROTATION_DUE")
                self.assertFalse(ver.verify_svid(cert, base + ttl + 10)["verified"])
            return _t

        setattr(TestSPIFFEMTLSAndNetworkPolicy, f"test_{96 + idx:03d}_spiffe_svid_rotation_{idx:02d}", _mk_svid())

    # 147..196: 50 Zero-Trust NetworkPolicy & Egress Firewall sweeps
    for idx in range(1, 51):
        def _mk_np(i=idx):
            def _t(self: unittest.TestCase) -> None:
                sim = ZeroTrustNetworkPolicySimulator()
                port = 8000 + i
                sim.add_allow_rule("BOTH", f"ns-a-{i}", "client", f"ns-b-{i}", "server", port)
                self.assertTrue(sim.evaluate_flow(f"ns-a-{i}", "client", f"ns-b-{i}", "server", port)["allowed"])
                self.assertFalse(sim.evaluate_flow(f"ns-a-{i}", "client", f"ns-b-{i}", "server", port + 1)["allowed"])
                fw = EgressDNSPolicyFirewall({f"svc{i}.trusted.internal"})
                self.assertTrue(fw.check_egress(f"api.svc{i}.trusted.internal", 443)["allowed"])
                self.assertFalse(fw.check_egress("169.254.169.254", 443)["allowed"])
            return _t

        setattr(TestSPIFFEMTLSAndNetworkPolicy, f"test_{146 + idx:03d}_netpol_egress_case_{idx:02d}", _mk_np())

    # 197..256: 60 Pod Security Admission (Restricted) & VAP sweeps
    for idx in range(1, 31):
        def _mk_psa(i=idx):
            def _t(self: unittest.TestCase) -> None:
                psa = PodSecurityAdmissionEngine()
                pod = _clean_pod_spec()
                if i % 3 == 0:
                    pod["hostPID"] = True
                    self.assertFalse(psa.evaluate_pod(pod, "restricted")["admitted"])
                elif i % 3 == 1:
                    pod["containers"][0]["securityContext"]["readOnlyRootFilesystem"] = False
                    self.assertFalse(psa.evaluate_pod(pod, "restricted")["admitted"])
                else:
                    pod["securityContext"]["runAsUser"] = 10000 + i
                    self.assertTrue(psa.evaluate_pod(pod, "restricted")["admitted"])
            return _t

        setattr(TestPodAdmissionRBACAndAuditChain, f"test_{196 + idx:03d}_psa_restricted_case_{idx:02d}", _mk_psa())

    for idx in range(1, 31):
        def _mk_vap(i=idx):
            def _t(self: unittest.TestCase) -> None:
                vap = ValidatingAdmissionPolicyEvaluator({"ghcr.io", "registry.internal.io"})
                wl = _clean_vap_workload()
                digest = f"{i:064x}"
                if i % 2 == 0:
                    wl["containers"][0]["image"] = f"registry.internal.io/team/svc-{i}@sha256:{digest}"
                    self.assertTrue(vap.evaluate_workload(wl)["admitted"])
                else:
                    wl["containers"][0]["image"] = f"evil.registry.io/team/svc-{i}@sha256:{digest}"
                    self.assertFalse(vap.evaluate_workload(wl)["admitted"])
            return _t

        setattr(TestPodAdmissionRBACAndAuditChain, f"test_{226 + idx:03d}_vap_digest_case_{idx:02d}", _mk_vap())

    # 257..314: 58 RBAC Least-Privilege & HMAC Audit Chain sweeps
    for idx in range(1, 31):
        def _mk_rbac(i=idx):
            def _t(self: unittest.TestCase) -> None:
                ana = RBACLeastPrivilegeAnalyzer()
                if i % 2 == 0:
                    res = ana.analyze_binding(f"system:serviceaccount:ns{i}:app", "Role", f"r-{i}", [{"verbs": ["get"], "resources": ["configmaps"]}])
                    self.assertTrue(res["compliant"])
                else:
                    res = ana.analyze_binding(f"system:serviceaccount:ns{i}:app", "Role", f"r-{i}", [{"verbs": ["get", "list"], "resources": ["secrets"]}])
                    self.assertFalse(res["compliant"])
                    self.assertIn("BROAD_SECRETS_READ_ACCESS", res["findings"])
            return _t

        setattr(TestPodAdmissionRBACAndAuditChain, f"test_{256 + idx:03d}_rbac_least_priv_{idx:02d}", _mk_rbac())

    for idx in range(1, 29):
        def _mk_ch(i=idx):
            def _t(self: unittest.TestCase) -> None:
                ch = K8sSecurityAuditChain(f"k8s-300th-chain-key-{i:04d}".encode("utf-8"))
                steps = (i % 4) + 2
                for s in range(1, steps + 1):
                    ch.append("ADMISSION_EVENT", f"cluster-{i}", {"step": s, "ok": True}, 1760000000 + s)
                ok, msg = ch.verify()
                self.assertTrue(ok)
                self.assertEqual(msg, f"VERIFIED_{steps}_ENTRIES")
            return _t

        setattr(TestPodAdmissionRBACAndAuditChain, f"test_{286 + idx:03d}_k8s_audit_chain_{idx:02d}", _mk_ch())


_register_parametric_tests()


if __name__ == "__main__":
    unittest.main()
