#!/usr/bin/env python3
"""Comprehensive 330+ Unit Test Suite for the Tri-Plane AI Security Auditing Engine.

Covers:
- Pillar I: `gpu_k8s_isolation_auditor.py` (GPU-001..GPU-018 + VRAM/MIG/DoW calculator)
- Pillar II: `cloudflare_edge_waf_auditor.py` (CFE-001..CFE-018 + Edge Burst/Origin Shielding evaluator)
- Pillar III: `lakehouse_catalog_pii_auditor.py` (LKH-001..LKH-018 + GDPR Retention/Masking evaluator)
- Pillar IV: `unified_triplane_sarif_gate.py` (GCL-KC01..GCL-KC06 + 60-rule OASIS SARIF 2.1.0 gate)

Zero external dependencies, zero static credential literals (all synthetic test tokens
built via runtime concatenation), safe under `PYTHONDONTWRITEBYTECODE=1 python3 -B`.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import cloudflare_edge_waf_auditor as cfe
import gpu_k8s_isolation_auditor as gpu
import lakehouse_catalog_pii_auditor as lkh
import unified_triplane_sarif_gate as gate


PINNED_DIGEST = "@sha256:" + ("a1b2c3d4" * 8)
VALID_SHA256 = "f0e1d2c3" * 8


def _safe_gpu_pod(name: str = "safe-vllm") -> dict:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": "ai-prod", "labels": {"workload-role": "inference"}},
        "spec": {
            "hostIPC": False,
            "hostPID": False,
            "automountServiceAccountToken": False,
            "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [
                {
                    "name": "vllm",
                    "image": f"nvcr.io/nvidia/vllm:25.01{PINNED_DIGEST}",
                    "securityContext": {
                        "privileged": False,
                        "capabilities": {"drop": ["ALL"]},
                    },
                    "resources": {"limits": {"nvidia.com/mig-3g.40gb": "1"}},
                    "volumeMounts": [
                        {"name": "model-weights", "mountPath": "/models", "readOnly": True},
                    ],
                }
            ],
        },
    }


def _rule_ids(findings: list) -> set[str]:
    return {f.rule_id for f in findings}


# =============================================================================
# SECTION A: PILLAR I — AI GPU KUBERNETES AUDITOR (GPU-001..GPU-018)
# =============================================================================
class TestPillar1GpuRules(unittest.TestCase):
    def test_catalog_has_exact_18_gpu_rules(self) -> None:
        expected = {f"GPU-{i:03d}" for i in range(1, 19)}
        self.assertEqual(set(gpu.RULE_CATALOG.keys()), expected)

    def test_gpu_001_privileged_container_detected(self) -> None:
        doc = _safe_gpu_pod("priv-pod")
        doc["spec"]["containers"][0]["securityContext"]["privileged"] = True
        self.assertIn("GPU-001", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_001_privileged_init_container_detected(self) -> None:
        doc = _safe_gpu_pod("priv-init")
        doc["spec"]["initContainers"] = [
            {
                "name": "init-drv",
                "image": f"nvcr.io/nvidia/cuda:12.6{PINNED_DIGEST}",
                "securityContext": {"privileged": True, "seccompProfile": {"type": "RuntimeDefault"}},
            }
        ]
        self.assertIn("GPU-001", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_001_hardened_pod_passes(self) -> None:
        self.assertNotIn("GPU-001", _rule_ids(gpu.audit_config(_safe_gpu_pod())))

    def test_gpu_002_host_ipc_detected(self) -> None:
        doc = _safe_gpu_pod("ipc-pod")
        doc["spec"]["hostIPC"] = True
        self.assertIn("GPU-002", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_002_host_pid_detected(self) -> None:
        doc = _safe_gpu_pod("pid-pod")
        doc["spec"]["hostPID"] = True
        self.assertIn("GPU-002", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_002_both_host_ipc_and_pid_detected(self) -> None:
        doc = _safe_gpu_pod("both-pod")
        doc["spec"]["hostIPC"] = True
        doc["spec"]["hostPID"] = True
        fs = [f for f in gpu.audit_config(doc) if f.rule_id == "GPU-002"]
        self.assertEqual(len(fs), 1)
        self.assertIn("hostIPC=true", fs[0].evidence)
        self.assertIn("hostPID=true", fs[0].evidence)

    def test_gpu_002_isolated_pod_passes(self) -> None:
        self.assertNotIn("GPU-002", _rule_ids(gpu.audit_config(_safe_gpu_pod())))

    def test_gpu_003_timeslicing_without_mig_detected(self) -> None:
        doc = {"kind": "ConfigMap", "metadata": {"name": "dp"}, "multi_tenant": True, "gpu_sharing_mode": "time-slicing", "mig_strategy": "none"}
        self.assertIn("GPU-003", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_003_mps_without_mig_detected(self) -> None:
        doc = {"kind": "ConfigMap", "metadata": {"name": "dp"}, "sharing": {"mps": {"enabled": True}}, "mig": {"strategy": "none"}}
        self.assertIn("GPU-003", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_003_timeslicing_replicas_gt_1_detected(self) -> None:
        doc = {"kind": "ConfigMap", "metadata": {"name": "dp"}, "sharing": {"timeSlicing": {"replicas": 4}}, "mig": {"strategy": "none"}}
        self.assertIn("GPU-003", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_003_mig_mixed_passes(self) -> None:
        doc = {"kind": "ConfigMap", "metadata": {"name": "dp"}, "multi_tenant": True, "mig": {"strategy": "mixed"}}
        self.assertNotIn("GPU-003", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_003_mig_single_passes(self) -> None:
        doc = {"kind": "ConfigMap", "metadata": {"name": "dp"}, "multi_tenant": True, "mig": {"strategy": "single"}}
        self.assertNotIn("GPU-003", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_004_dev_nvidia0_hostpath_detected(self) -> None:
        doc = _safe_gpu_pod("hp-nv0")
        doc["spec"]["volumes"] = [{"name": "nv", "hostPath": {"path": "/dev/nvidia0"}}]
        self.assertIn("GPU-004", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_004_usr_local_cuda_hostpath_detected(self) -> None:
        doc = _safe_gpu_pod("hp-cuda")
        doc["spec"]["volumes"] = [{"name": "cuda", "hostPath": {"path": "/usr/local/cuda"}}]
        self.assertIn("GPU-004", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_004_safe_emptydir_passes(self) -> None:
        doc = _safe_gpu_pod("safe-vol")
        doc["spec"]["volumes"] = [{"name": "shm", "emptyDir": {"medium": "Memory"}}]
        self.assertNotIn("GPU-004", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_005_cleartext_nccl_detected(self) -> None:
        doc = {"kind": "PyTorchJob", "metadata": {"name": "train"}, "nccl": {"tls_enabled": False, "isolated_network_policy": False}}
        self.assertIn("GPU-005", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_005_nccl_encrypted_without_netpol_detected(self) -> None:
        doc = {"kind": "PyTorchJob", "metadata": {"name": "train"}, "nccl": {"ipsec_enabled": True, "isolated_network_policy": False}}
        self.assertIn("GPU-005", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_005_nccl_env_without_encryption_detected(self) -> None:
        doc = _safe_gpu_pod("nccl-env")
        doc["spec"]["containers"][0]["env"] = [{"name": "NCCL_DEBUG", "value": "INFO"}]
        self.assertIn("GPU-005", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_005_encrypted_and_isolated_passes(self) -> None:
        doc = {"kind": "PyTorchJob", "metadata": {"name": "train"}, "nccl": {"wireguard_enabled": True, "isolated_network_policy": True}}
        self.assertNotIn("GPU-005", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_006_sovereign_model_without_cc_detected(self) -> None:
        doc = {"kind": "Deployment", "metadata": {"name": "sov"}, "sovereign_model": True, "confidential_computing": {"mode": "off", "tee_attestation_verified": False}}
        self.assertIn("GPU-006", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_006_cc_on_without_attestation_detected(self) -> None:
        doc = {"kind": "Deployment", "metadata": {"name": "sov"}, "regulated_weights": True, "confidential_computing": {"mode": "cc-on", "tee_attestation_verified": False}}
        self.assertIn("GPU-006", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_006_cc_on_with_verified_attestation_passes(self) -> None:
        doc = {"kind": "Deployment", "metadata": {"name": "sov"}, "regulated_weights": True, "confidential_computing": {"mode": "cc-on", "tee_attestation_verified": True}}
        self.assertNotIn("GPU-006", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_007_writable_weights_in_inference_detected(self) -> None:
        doc = _safe_gpu_pod("rw-weights")
        doc["spec"]["containers"][0]["volumeMounts"] = [{"name": "model-weights", "mountPath": "/models", "readOnly": False}]
        self.assertIn("GPU-007", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_007_writable_lora_adapter_detected(self) -> None:
        doc = _safe_gpu_pod("rw-lora")
        doc["spec"]["containers"][0]["volumeMounts"] = [{"name": "lora-pvc", "mountPath": "/adapters"}]
        self.assertIn("GPU-007", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_007_readonly_weights_passes(self) -> None:
        self.assertNotIn("GPU-007", _rule_ids(gpu.audit_config(_safe_gpu_pod())))

    def test_gpu_008_unauthenticated_vllm_port_8000_detected(self) -> None:
        doc = _safe_gpu_pod("unauth-vllm")
        doc["spec"]["containers"][0]["ports"] = [{"containerPort": 8000}]
        self.assertIn("GPU-008", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_008_unauthenticated_ray_dashboard_8265_detected(self) -> None:
        doc = {"kind": "Service", "metadata": {"name": "ray-dash"}, "spec": {"ports": [{"port": 8265}]}}
        self.assertIn("GPU-008", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_008_inference_endpoint_missing_mtls_detected(self) -> None:
        doc = {"kind": "Service", "metadata": {"name": "triton"}, "inference_endpoints": [{"name": "grpc", "port": 8001, "mtls_enabled": False, "auth_required": True}]}
        self.assertIn("GPU-008", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_008_authenticated_mtls_port_passes(self) -> None:
        doc = _safe_gpu_pod("auth-vllm")
        doc["spec"]["containers"][0]["ports"] = [{"containerPort": 8000}]
        doc["inference_auth"] = {"mtls_enabled": True, "oidc_enabled": True}
        self.assertNotIn("GPU-008", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_009_missing_resource_quota_gpu_cap_detected(self) -> None:
        doc = {"kind": "ResourceQuota", "metadata": {"name": "ai-rq"}, "spec": {"hard": {"cpu": "64"}}}
        self.assertIn("GPU-009", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_009_uncapped_hpa_max_replicas_detected(self) -> None:
        doc = {"kind": "HorizontalPodAutoscaler", "metadata": {"name": "vllm-hpa"}, "spec": {"maxReplicas": 120}}
        self.assertIn("GPU-009", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_009_missing_limit_range_in_ns_policy_detected(self) -> None:
        doc = {"kind": "Namespace", "metadata": {"name": "ai-ns"}, "gpu_namespace_policy": {"has_resource_quota": True, "has_limit_range": False}}
        self.assertIn("GPU-009", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_009_bounded_quota_and_hpa_pass(self) -> None:
        rq = {"kind": "ResourceQuota", "metadata": {"name": "ai-rq"}, "spec": {"hard": {"limits.nvidia.com/gpu": 16}}}
        hpa = {"kind": "HorizontalPodAutoscaler", "metadata": {"name": "vllm-hpa"}, "spec": {"maxReplicas": 16}}
        self.assertNotIn("GPU-009", _rule_ids(gpu.audit_config([rq, hpa])))

    def test_gpu_010_overprivileged_sa_pods_exec_detected(self) -> None:
        doc = _safe_gpu_pod("sa-exec")
        doc["spec"]["automountServiceAccountToken"] = True
        doc["service_account_permissions"] = ["pods/exec"]
        self.assertIn("GPU-010", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_010_cluster_admin_role_detected(self) -> None:
        doc = _safe_gpu_pod("sa-admin")
        doc["spec"]["automountServiceAccountToken"] = True
        doc["service_account_roles"] = ["cluster-admin"]
        self.assertIn("GPU-010", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_010_automount_false_passes(self) -> None:
        doc = _safe_gpu_pod("sa-safe")
        doc["spec"]["automountServiceAccountToken"] = False
        doc["service_account_permissions"] = ["pods/exec"]
        self.assertNotIn("GPU-010", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_011_latest_image_tag_detected(self) -> None:
        doc = _safe_gpu_pod("latest-img")
        doc["spec"]["containers"][0]["image"] = "vllm/vllm-openai:latest"
        self.assertIn("GPU-011", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_011_missing_sha256_digest_detected(self) -> None:
        doc = _safe_gpu_pod("unpinned-img")
        doc["spec"]["containers"][0]["image"] = "nvcr.io/nvidia/pytorch:25.01-py3"
        self.assertIn("GPU-011", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_011_pinned_sha256_digest_passes(self) -> None:
        self.assertNotIn("GPU-011", _rule_ids(gpu.audit_config(_safe_gpu_pod())))

    def test_gpu_012_missing_seccomp_detected(self) -> None:
        doc = _safe_gpu_pod("no-seccomp")
        doc["spec"]["securityContext"] = {}
        self.assertIn("GPU-012", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_012_dangerous_cap_sys_admin_detected(self) -> None:
        doc = _safe_gpu_pod("cap-admin")
        doc["spec"]["containers"][0]["securityContext"]["capabilities"] = {"add": ["SYS_ADMIN"]}
        self.assertIn("GPU-012", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_012_dangerous_cap_ipc_lock_detected(self) -> None:
        doc = _safe_gpu_pod("cap-ipc")
        doc["spec"]["containers"][0]["securityContext"]["capabilities"] = {"add": ["CAP_IPC_LOCK"]}
        self.assertIn("GPU-012", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_012_runtime_default_passes(self) -> None:
        self.assertNotIn("GPU-012", _rule_ids(gpu.audit_config(_safe_gpu_pod())))

    def test_gpu_013_dra_missing_tenant_label_detected(self) -> None:
        doc = {"kind": "ResourceClaim", "metadata": {"name": "claim-a"}, "dra": {"shared_across_untrusted_namespaces": False}}
        self.assertIn("GPU-013", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_013_dra_shared_across_untrusted_detected(self) -> None:
        doc = {"kind": "DeviceClass", "metadata": {"name": "h100", "labels": {"tenant-id": "t1"}}, "dra": {"shared_across_untrusted_namespaces": True}}
        self.assertIn("GPU-013", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_013_dra_isolated_passes(self) -> None:
        doc = {"kind": "ResourceClaim", "metadata": {"name": "claim-a", "labels": {"tenant.security/isolation": "tenant-a"}}, "dra": {"shared_across_untrusted_namespaces": False}}
        self.assertNotIn("GPU-013", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_014_dcgm_no_tls_detected(self) -> None:
        doc = {"kind": "DaemonSet", "metadata": {"name": "dcgm"}, "dcgm_exporter": {"tls_enabled": False, "scrape_allowlist": ["10.0.1.0/24"]}}
        self.assertIn("GPU-014", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_014_dcgm_cluster_wide_detected(self) -> None:
        doc = {"kind": "DaemonSet", "metadata": {"name": "dcgm"}, "dcgm_exporter": {"tls_enabled": True, "scrape_allowlist": ["10.0.1.0/24"], "cluster_wide_exposed": True}}
        self.assertIn("GPU-014", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_014_dcgm_hardened_passes(self) -> None:
        doc = {"kind": "DaemonSet", "metadata": {"name": "dcgm"}, "dcgm_exporter": {"tls_enabled": True, "scrape_allowlist": ["10.0.1.0/24"], "cluster_wide_exposed": False}}
        self.assertNotIn("GPU-014", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_015_unencrypted_pii_nvme_detected(self) -> None:
        doc = {"kind": "Job", "metadata": {"name": "ft"}, "checkpoint_storage": {"type": "nvme-local", "contains_pii": True, "luks_encrypted": False}}
        self.assertIn("GPU-015", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_015_luks_encrypted_pii_nvme_passes(self) -> None:
        doc = {"kind": "Job", "metadata": {"name": "ft"}, "checkpoint_storage": {"type": "nvme-local", "contains_pii": True, "luks_encrypted": True}}
        self.assertNotIn("GPU-015", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_016_unconstrained_egress_cidr_detected(self) -> None:
        doc = {"kind": "Pod", "metadata": {"name": "train"}, "egress_policy": {"default_deny": True, "allowed_cidrs": ["0.0.0.0/0"]}}
        self.assertIn("GPU-016", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_016_network_policy_quad_zero_detected(self) -> None:
        doc = {"kind": "NetworkPolicy", "metadata": {"name": "np"}, "spec": {"egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}]}}
        self.assertIn("GPU-016", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_016_default_deny_scoped_egress_passes(self) -> None:
        doc = {"kind": "Pod", "metadata": {"name": "train"}, "egress_policy": {"default_deny": True, "allowed_cidrs": ["10.20.0.0/16"]}}
        self.assertNotIn("GPU-016", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_017_pickle_weight_loader_detected(self) -> None:
        doc = {"kind": "Deployment", "metadata": {"name": "llm"}, "weight_loader": {"format": "pt", "allow_pickle": True, "enforce_safetensors": False, "sha256_manifest_verified": False}}
        self.assertIn("GPU-017", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_017_container_args_pt_detected(self) -> None:
        doc = _safe_gpu_pod("args-pt")
        doc["spec"]["containers"][0]["args"] = ["--load-format pt", "--model /models/m.pt"]
        self.assertIn("GPU-017", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_017_safetensors_sha256_passes(self) -> None:
        doc = {"kind": "Deployment", "metadata": {"name": "llm"}, "weight_loader": {"format": "safetensors", "allow_pickle": False, "enforce_safetensors": True, "sha256_manifest_verified": True}}
        self.assertNotIn("GPU-017", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_018_gpu_pool_missing_taint_detected(self) -> None:
        doc = {"kind": "Cluster", "metadata": {"name": "c"}, "gpu_node_pools": [{"name": "h100-pool", "taints": []}]}
        self.assertIn("GPU-018", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_018_untrusted_pod_wildcard_toleration_detected(self) -> None:
        doc = {
            "kind": "Pod",
            "metadata": {"name": "web"},
            "role": "web",
            "spec": {"tolerations": [{"operator": "Exists"}], "containers": []},
        }
        self.assertIn("GPU-018", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_018_tainted_gpu_pool_passes(self) -> None:
        doc = {"kind": "Cluster", "metadata": {"name": "c"}, "gpu_node_pools": [{"name": "h100-pool", "taints": [{"key": "nvidia.com/gpu", "effect": "NoSchedule"}]}]}
        self.assertNotIn("GPU-018", _rule_ids(gpu.audit_config(doc)))

    def test_gpu_yaml_subset_parser_multidoc(self) -> None:
        yml = (
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: y1\nspec:\n  hostIPC: true\n  containers:\n"
            f"    - name: c1\n      image: nvcr.io/nvidia/vllm:25.01{PINNED_DIGEST}\n"
            "      securityContext:\n        privileged: true\n---\n"
            "apiVersion: v1\nkind: ResourceQuota\nmetadata:\n  name: rq1\nspec:\n  hard:\n    cpu: 8\n"
        )
        rids = _rule_ids(gpu.audit_text(yml, "cluster.yaml"))
        self.assertTrue({"GPU-001", "GPU-002", "GPU-009"}.issubset(rids))

    def test_gpu_dow_calculator_unmitigated_critical(self) -> None:
        res = gpu.calculate_gpu_dow_exposure(
            gpu_sku="H100-80GB", gpu_count_per_replica=8, max_replicas=32, attack_duration_hours=24.0,
            has_resource_quota=False, has_hpa_cap=False, has_edge_rate_limit=False,
        )
        self.assertEqual(res["risk_tier"], "CRITICAL")
        self.assertEqual(res["ecosystem_ref"], "LS-143 ($129) / tool_317-318")
        self.assertGreater(res["unmitigated_blast_radius_usd"], 20000.0)

    def test_gpu_dow_calculator_mitigated_savings(self) -> None:
        res = gpu.calculate_gpu_dow_exposure(
            gpu_sku="B200-192GB", gpu_count_per_replica=8, max_replicas=32, mig_slices_per_gpu=4,
            has_resource_quota=True, quota_gpu_limit=16, has_hpa_cap=True, has_edge_rate_limit=True,
        )
        self.assertEqual(res["effective_vram_gb_per_slice"], 48.0)
        self.assertGreater(res["savings_from_controls_usd"], 0.0)
        self.assertLess(res["effective_blast_radius_usd"], res["unmitigated_blast_radius_usd"])

    def test_gpu_dow_calculator_invalid_inputs_raise(self) -> None:
        with self.assertRaises(ValueError):
            gpu.calculate_gpu_dow_exposure(max_replicas=0)
        with self.assertRaises(ValueError):
            gpu.calculate_gpu_dow_exposure(min_replicas=10, max_replicas=5)
        with self.assertRaises(ValueError):
            gpu.calculate_gpu_dow_exposure(attack_duration_hours=-1)

    def test_gpu_sarif_and_markdown_outputs(self) -> None:
        doc = _safe_gpu_pod("s1")
        doc["spec"]["hostIPC"] = True
        fs = gpu.audit_config(doc, "pod.json")
        sarif = gpu.build_sarif(fs, "pod.json")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertIn("LS-143 ($129)", sarif["runs"][0]["properties"]["ecosystem"])
        md = gpu.format_markdown(fs, "pod.json")
        self.assertIn("GPU-002", md)
        self.assertIn("LS-143 ($129)", md)

    def test_gpu_cli_fail_on_and_missing_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "pod.json"
            doc = _safe_gpu_pod("cli-pod")
            doc["spec"]["hostPID"] = True
            fp.write_text(json.dumps(doc), encoding="utf-8")
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = gpu.main(["--input", str(fp), "--format", "json", "--fail-on", "critical"])
            self.assertEqual(rc, 1)
            self.assertIn("GPU-002", out_buf.getvalue())
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_missing = gpu.main(["--input", str(Path(tmp) / "nope.json")])
            self.assertEqual(rc_missing, 1)


# =============================================================================
# SECTION B: PILLAR II — CLOUDFLARE EDGE & WAF AUDITOR (CFE-001..CFE-018)
# =============================================================================
class TestPillar2CloudflareRules(unittest.TestCase):
    def test_catalog_has_exact_18_cfe_rules(self) -> None:
        expected = {f"CFE-{i:03d}" for i in range(1, 19)}
        self.assertEqual(set(cfe.RULE_CATALOG.keys()), expected)

    def test_cfe_001_plaintext_token_in_wrangler_vars_detected_and_redacted(self) -> None:
        # Runtime-concatenated synthetic secret (Push-Protection safe)
        synth_tok = "cf_edge_" + "synth_" + "9x8y7z6w5v4u"
        doc = {"name": "ai-edge", "compatibility_date": "2026-01-15", "vars": {"OPENAI_API_TOKEN": synth_tok}}
        fs = [f for f in cfe.audit_config(doc) if f.rule_id == "CFE-001"]
        self.assertEqual(len(fs), 1)
        self.assertNotIn(synth_tok, fs[0].evidence)
        self.assertIn("REDACTED", fs[0].evidence)

    def test_cfe_001_env_vars_dynamic_aws_shape_detected(self) -> None:
        synth_aws = "AK" + "IA" + "0123456789ABCDEF"
        doc = {"name": "ai-edge", "compatibility_date": "2026-01-15", "env": {"prod": {"vars": {"CUSTOM_REF": synth_aws}}}}
        fs = [f for f in cfe.audit_config(doc) if f.rule_id == "CFE-001"]
        self.assertEqual(len(fs), 1)
        self.assertNotIn(synth_aws, fs[0].evidence)

    def test_cfe_001_env_vars_dynamic_stripe_shape_detected(self) -> None:
        synth_stripe = "sk_" + "live_" + "abcdefghijklmnop1234"
        doc = {"name": "billing-edge", "compatibility_date": "2026-01-15", "vars": {"BILLING_REF": synth_stripe}}
        self.assertIn("CFE-001", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_001_safe_nonsecret_vars_pass(self) -> None:
        doc = {"name": "ai-edge", "compatibility_date": "2026-01-15", "vars": {"ENVIRONMENT": "production", "REGION": "us-east"}}
        self.assertNotIn("CFE-001", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_001_toml_parsing_with_wrangler_vars(self) -> None:
        synth_secret = "whsec_" + "demo_" + "1234567890"
        toml_txt = f'name = "edge-gw"\ncompatibility_date = "2026-02-01"\n[vars]\nWEBHOOK_SECRET = "{synth_secret}"\n'
        self.assertIn("CFE-001", _rule_ids(cfe.audit_text(toml_txt, "wrangler.toml")))

    def test_cfe_002_waf_log_mode_detected(self) -> None:
        doc = {"waf": {"mode": "log"}}
        self.assertIn("CFE-002", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_002_waf_simulate_rule_detected(self) -> None:
        doc = {"waf_rules": [{"name": "owasp-core", "action": "simulate"}]}
        self.assertIn("CFE-002", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_002_waf_disabled_rule_detected(self) -> None:
        doc = {"waf_rules": [{"name": "sqli-rule", "action": "block", "enabled": False}]}
        self.assertIn("CFE-002", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_002_waf_block_mode_passes(self) -> None:
        doc = {"waf": {"mode": "block", "rules": [{"name": "owasp", "action": "managed_challenge", "enabled": True}]}}
        self.assertNotIn("CFE-002", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_003_public_r2_dev_bucket_detected(self) -> None:
        doc = {"r2_buckets": [{"bucket_name": "ai-checkpoints", "r2_dev_enabled": True}]}
        self.assertIn("CFE-003", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_003_unauthenticated_r2_custom_domain_detected(self) -> None:
        doc = {"r2_buckets": [{"bucket_name": "datasets", "custom_domain": "data.example.com", "access_protected": False}]}
        self.assertIn("CFE-003", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_003_private_r2_bucket_passes(self) -> None:
        doc = {"r2_buckets": [{"bucket_name": "datasets", "r2_dev_enabled": False, "custom_domain": "data.example.com", "access_protected": True}]}
        self.assertNotIn("CFE-003", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_004_write_kv_on_public_readonly_route_detected(self) -> None:
        doc = {"route_role": "public-readonly", "kv_namespaces": [{"binding": "TENANT_CFG", "permission": "read_write"}]}
        self.assertIn("CFE-004", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_004_admin_d1_binding_detected(self) -> None:
        doc = {"d1_databases": [{"binding": "AI_META_DB", "permission": "admin"}]}
        self.assertIn("CFE-004", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_004_readonly_kv_on_public_route_passes(self) -> None:
        doc = {"route_role": "public-readonly", "kv_namespaces": [{"binding": "TENANT_CFG", "permission": "read"}]}
        self.assertNotIn("CFE-004", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_005_disabled_aop_detected(self) -> None:
        doc = {"origin_protection": {"authenticated_origin_pulls": False}}
        self.assertIn("CFE-005", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_005_direct_origin_ip_exposed_detected(self) -> None:
        doc = {"origin_protection": {"authenticated_origin_pulls": True, "block_direct_origin_ip": False}}
        self.assertIn("CFE-005", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_005_full_origin_mtls_passes(self) -> None:
        doc = {"origin_protection": {"authenticated_origin_pulls": True, "origin_ca_verified": True, "block_direct_origin_ip": True, "verify_cf_connecting_ip": True}}
        self.assertNotIn("CFE-005", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_006_missing_jwks_signature_detected(self) -> None:
        doc = {"access_jwt": {"required": True, "verify_jwks_signature": False, "verify_aud": True, "verify_iss": True}}
        self.assertIn("CFE-006", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_006_missing_aud_check_detected(self) -> None:
        doc = {"access_jwt": {"required": True, "verify_jwks_signature": True, "verify_aud": False, "verify_iss": True}}
        self.assertIn("CFE-006", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_006_full_access_jwt_validation_passes(self) -> None:
        doc = {"access_jwt": {"required": True, "verify_jwks_signature": True, "expected_aud": "aud-123", "expected_iss": "https://corp.cloudflareaccess.com"}}
        self.assertNotIn("CFE-006", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_007_dynamic_fetch_without_allowlist_detected(self) -> None:
        doc = {"worker_egress": {"dynamic_fetch_enabled": True, "allowed_hosts": []}}
        self.assertIn("CFE-007", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_007_worker_js_ssrf_detected(self) -> None:
        js = "export default { async fetch(request) { const userUrl = params.get('u'); return fetch(userUrl); } }"
        self.assertIn("CFE-007", _rule_ids(cfe.audit_text(js, "worker.js")))

    def test_cfe_007_worker_js_with_allowlist_passes(self) -> None:
        js = "const ALLOWED_HOSTS = new Set(['api.corp.internal']); export default { async fetch(r) { if (!ALLOWED_HOSTS.has(host)) return new Response('', {status:403}); return fetch(userUrl); } }"
        self.assertNotIn("CFE-007", _rule_ids(cfe.audit_text(js, "worker.js")))

    def test_cfe_007_structured_allowlist_passes(self) -> None:
        doc = {"worker_egress": {"dynamic_fetch_enabled": True, "allowed_hosts": ["api.trusted.io"], "block_private_ips": True}}
        self.assertNotIn("CFE-007", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_008_missing_rate_limit_detected(self) -> None:
        doc = {"rate_limiting": {"enabled": False}}
        self.assertIn("CFE-008", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_008_excessive_burst_rpm_detected(self) -> None:
        doc = {"rate_limiting": {"enabled": True, "requests_per_period": 1200, "period_seconds": 60, "token_bucket_enabled": True}}
        self.assertIn("CFE-008", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_008_no_token_bucket_detected(self) -> None:
        doc = {"rate_limiting": {"enabled": True, "requests_per_period": 300, "period_seconds": 60, "token_bucket_enabled": False}}
        self.assertIn("CFE-008", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_008_hardened_rate_limit_passes(self) -> None:
        doc = {"rate_limiting": {"enabled": True, "requests_per_period": 300, "period_seconds": 60, "token_bucket_enabled": True}}
        self.assertNotIn("CFE-008", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_009_flexible_ssl_detected(self) -> None:
        doc = {"ssl_tls": {"mode": "flexible", "min_tls_version": "1.3"}}
        self.assertIn("CFE-009", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_009_tls_1_2_detected(self) -> None:
        doc = {"ssl_tls": {"mode": "strict", "min_tls_version": "1.2"}}
        self.assertIn("CFE-009", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_009_strict_tls_1_3_passes(self) -> None:
        doc = {"ssl_tls": {"mode": "strict", "min_tls_version": "1.3"}}
        self.assertNotIn("CFE-009", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_010_missing_csp_and_preload_detected(self) -> None:
        doc = {"security_headers": {"Strict-Transport-Security": "max-age=3600", "X-Content-Type-Options": "nosniff"}}
        self.assertIn("CFE-010", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_010_complete_headers_pass(self) -> None:
        doc = {
            "security_headers": {
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
                "Content-Security-Policy": "default-src 'none'",
                "X-Content-Type-Options": "nosniff",
            }
        }
        self.assertNotIn("CFE-010", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_011_tunnel_no_tls_verify_detected(self) -> None:
        doc = {"tunnel": {"ingress": [{"hostname": "api.ai.corp", "service": "https://vllm:8443", "originRequest": {"noTLSVerify": True}}]}}
        self.assertIn("CFE-011", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_011_tunnel_wildcard_catchall_k8s_detected(self) -> None:
        doc = {"tunnel": {"ingress": [{"hostname": "*.internal.corp", "service": "http://k8s-ingress.default.svc:80"}]}}
        self.assertIn("CFE-011", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_011_tunnel_yaml_parsing(self) -> None:
        yml = "ingress:\n  - hostname: api.corp.io\n    service: https://10.0.1.5:8443\n    originRequest:\n      noTLSVerify: true\n  - service: http_status:404\n"
        self.assertIn("CFE-011", _rule_ids(cfe.audit_text(yml, "cloudflared.yaml")))

    def test_cfe_011_hardened_tunnel_passes(self) -> None:
        doc = {
            "tunnel": {
                "ingress": [
                    {"hostname": "api.ai.corp", "service": "https://vllm.ai-prod.svc:8443", "originRequest": {"noTLSVerify": False}},
                    {"service": "http_status:404"},
                ]
            }
        }
        self.assertNotIn("CFE-011", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_012_ai_gateway_missing_pii_redaction_detected(self) -> None:
        doc = {"ai_gateway": {"max_prompt_tokens": 4096, "pii_redaction_enabled": False, "tenant_token_budget": 100000}}
        self.assertIn("CFE-012", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_012_ai_gateway_missing_token_budget_detected(self) -> None:
        doc = {"ai_gateway": {"max_prompt_tokens": 4096, "pii_redaction_enabled": True, "tenant_token_budget": 0}}
        self.assertIn("CFE-012", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_012_ai_gateway_hardened_passes(self) -> None:
        doc = {"ai_gateway": {"max_prompt_tokens": 4096, "pii_redaction_enabled": True, "tenant_token_budget": 250000}}
        self.assertNotIn("CFE-012", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_013_api_shield_disabled_detected(self) -> None:
        doc = {"api_shield": {"schema_validation_enabled": False, "oversize_body_action": "block"}}
        self.assertIn("CFE-013", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_013_api_shield_oversize_log_detected(self) -> None:
        doc = {"api_shield": {"schema_validation_enabled": True, "validation_action": "block", "oversize_body_action": "log"}}
        self.assertIn("CFE-013", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_013_api_shield_block_passes(self) -> None:
        doc = {"api_shield": {"schema_validation_enabled": True, "validation_action": "block", "oversize_body_action": "block"}}
        self.assertNotIn("CFE-013", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_014_wildcard_cors_with_credentials_detected(self) -> None:
        doc = {"cors": {"allow_origin": "*", "allow_credentials": True}}
        self.assertIn("CFE-014", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_014_js_cors_wildcard_creds_detected(self) -> None:
        js = 'headers.set("Access-Control-Allow-Origin", "*"); headers.set("Access-Control-Allow-Credentials", "true");'
        self.assertIn("CFE-014", _rule_ids(cfe.audit_text(js, "cors.ts")))

    def test_cfe_014_pinned_origin_cors_passes(self) -> None:
        doc = {"cors": {"allow_origins": ["https://app.laabe.io"], "allow_credentials": True}}
        self.assertNotIn("CFE-014", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_015_turnstile_disabled_detected(self) -> None:
        doc = {"bot_management": {"enabled": False, "fail_mode": "fail_closed"}}
        self.assertIn("CFE-015", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_015_turnstile_fail_open_detected(self) -> None:
        doc = {"turnstile": {"enabled": True, "fail_mode": "fail_open", "protects_inference": True}}
        self.assertIn("CFE-015", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_015_turnstile_fail_closed_passes(self) -> None:
        doc = {"turnstile": {"enabled": True, "fail_mode": "fail_closed", "protects_inference": True}}
        self.assertNotIn("CFE-015", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_016_unredacted_logpush_auth_header_detected(self) -> None:
        doc = {"logpush": {"fields": ["ClientIP", "Authorization", "Prompt"], "pii_scrubbing_enabled": False}}
        self.assertIn("CFE-016", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_016_scrubbed_logpush_passes(self) -> None:
        doc = {"logpush": {"fields": ["ClientIP", "Authorization"], "pii_scrubbing_enabled": True}}
        self.assertNotIn("CFE-016", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_017_missing_compatibility_date_detected(self) -> None:
        doc = {"main": "src/index.ts", "compatibility_flags": ["nodejs_compat"]}
        self.assertIn("CFE-017", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_017_unsafe_eval_in_worker_js_detected(self) -> None:
        js = "const fn = new Function('x', 'return x+1'); eval('1+1');"
        self.assertIn("CFE-017", _rule_ids(cfe.audit_text(js, "eval.js")))

    def test_cfe_017_pinned_compat_date_passes(self) -> None:
        doc = {"main": "src/index.ts", "compatibility_date": "2026-03-01", "compatibility_flags": ["nodejs_compat"]}
        self.assertNotIn("CFE-017", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_018_wildcard_zone_token_detected(self) -> None:
        doc = {"api_tokens": [{"name": "tf-ci", "permissions": ["Zone:*"], "resources": {"com.cloudflare.api.account.*": "*"}}]}
        self.assertIn("CFE-018", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_018_scoped_api_token_passes(self) -> None:
        doc = {"api_tokens": [{"name": "tf-ci", "permissions": ["Workers Scripts:Edit"], "resources": {"com.cloudflare.api.account.acc123": "allow"}}]}
        self.assertNotIn("CFE-018", _rule_ids(cfe.audit_config(doc)))

    def test_cfe_burst_evaluator_hardened_vs_exposed(self) -> None:
        hardened = cfe.evaluate_edge_burst_shielding(
            peak_rps=100.0, rate_limit_rpm=300, waf_block_mode=True, turnstile_fail_closed=True, aop_mtls_enabled=True
        )
        exposed = cfe.evaluate_edge_burst_shielding(
            peak_rps=100.0, rate_limit_rpm=2000, waf_block_mode=False, turnstile_fail_closed=False, aop_mtls_enabled=False
        )
        self.assertEqual(hardened["posture_tier"], "HARDENED")
        self.assertEqual(hardened["ecosystem_ref"], "LS-142 ($99) / tool_319-320")
        self.assertEqual(exposed["posture_tier"], "CRITICAL")
        self.assertGreater(hardened["edge_cost_avoided_usd"], exposed["edge_cost_avoided_usd"])

    def test_cfe_burst_evaluator_invalid_inputs_raise(self) -> None:
        with self.assertRaises(ValueError):
            cfe.evaluate_edge_burst_shielding(peak_rps=0)
        with self.assertRaises(ValueError):
            cfe.evaluate_edge_burst_shielding(peak_rps=10, ai_gateway_cache_hit_ratio=0.99)
        with self.assertRaises(ValueError):
            cfe.evaluate_edge_burst_shielding(peak_rps=10, gpu_cost_per_1k_requests_usd=-1.0)

    def test_cfe_sarif_markdown_and_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "edge_bad.json"
            good = Path(tmp) / "edge_good.json"
            bad.write_text(json.dumps({"waf": {"mode": "log"}, "ssl_tls": {"mode": "flexible"}}), encoding="utf-8")
            good.write_text(json.dumps({"waf": {"mode": "block"}, "ssl_tls": {"mode": "strict", "min_tls_version": "1.3"}}), encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_bad = cfe.main(["--input", str(bad), "--format", "sarif", "--fail-on", "high"])
            self.assertEqual(rc_bad, 2)
            sarif = json.loads(buf.getvalue())
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc_good = cfe.main(["--input", str(good), "--format", "markdown", "--fail-on", "low"])
            self.assertEqual(rc_good, 0)
            self.assertIn("PASS", buf2.getvalue())

            err = io.StringIO()
            with redirect_stderr(err):
                rc_err = cfe.main(["--input", str(Path(tmp) / "missing.json")])
            self.assertEqual(rc_err, 1)


# =============================================================================
# SECTION C: PILLAR III — DATA LAKEHOUSE AUDITOR (LKH-001..LKH-018)
# =============================================================================
class TestPillar3LakehouseRules(unittest.TestCase):
    def test_catalog_has_exact_18_lkh_rules(self) -> None:
        expected = {f"LKH-{i:03d}" for i in range(1, 19)}
        self.assertEqual(set(lkh.RULE_CATALOG.keys()), expected)

    def test_lkh_001_unauthenticated_catalog_detected(self) -> None:
        doc = {"catalog_name": "polaris", "catalog_auth": {"mode": "none"}}
        self.assertIn("LKH-001", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_001_static_key_or_long_ttl_detected(self) -> None:
        doc1 = {"catalog_auth": {"mode": "oauth2", "static_api_key": True}}
        doc2 = {"catalog_auth": {"mode": "oidc", "token_ttl_minutes": 180}}
        self.assertIn("LKH-001", _rule_ids(lkh.audit_config(doc1)))
        self.assertIn("LKH-001", _rule_ids(lkh.audit_config(doc2)))

    def test_lkh_001_short_lived_oidc_passes(self) -> None:
        doc = {"catalog_auth": {"mode": "oidc", "static_api_key": False, "token_ttl_minutes": 30}}
        self.assertNotIn("LKH-001", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_002_missing_credential_vending_detected(self) -> None:
        doc = {"credential_vending": {"enabled": False, "static_iam_keys_distributed": True}}
        self.assertIn("LKH-002", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_002_enabled_vended_credentials_passes(self) -> None:
        doc = {"credential_vending": {"enabled": True, "header": "X-Iceberg-Access-Delegation: vended-credentials", "static_iam_keys_distributed": False}}
        self.assertNotIn("LKH-002", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_003_unencrypted_pii_table_detected(self) -> None:
        doc = {"tables": [{"name": "users_pii", "tags": ["PII"], "encryption": {"sse_kms_cmk": False, "parquet_modular_encryption": False}}]}
        self.assertIn("LKH-003", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_003_sse_kms_cmk_passes(self) -> None:
        doc = {"tables": [{"name": "users_pii", "tags": ["PII"], "encryption": {"sse_kms_cmk": True, "parquet_modular_encryption": False}}]}
        self.assertNotIn("LKH-003", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_003_parquet_modular_encryption_passes(self) -> None:
        doc = {"tables": [{"name": "clinical_phi", "tags": ["PHI"], "encryption": {"sse_kms_cmk": False, "parquet_modular_encryption": True}}]}
        self.assertNotIn("LKH-003", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_004_missing_column_masking_on_pii_detected(self) -> None:
        doc = {"tables": [{"name": "patients", "tags": ["PHI"], "column_masking_enabled": False, "row_level_security_enabled": True}]}
        self.assertIn("LKH-004", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_004_missing_rls_on_pci_detected(self) -> None:
        doc = {"tables": [{"name": "cards", "tags": ["PCI"], "column_masking_enabled": True, "row_level_security_enabled": False}]}
        self.assertIn("LKH-004", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_004_masking_and_rls_pass(self) -> None:
        doc = {"tables": [{"name": "patients", "tags": ["PHI"], "column_masking_enabled": True, "row_level_security_enabled": True}]}
        self.assertNotIn("LKH-004", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_005_snapshot_retention_gt_30d_detected(self) -> None:
        doc = {"tables": [{"name": "events", "snapshot_retention_days": 90}]}
        self.assertIn("LKH-005", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_005_iceberg_ms_property_gt_30d_detected(self) -> None:
        doc = {"tables": [{"name": "events", "properties": {"history.expire.max-snapshot-age-ms": 45 * 86_400_000}}]}
        self.assertIn("LKH-005", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_005_retention_30d_passes(self) -> None:
        doc = {"tables": [{"name": "events", "snapshot_retention_days": 30}]}
        self.assertNotIn("LKH-005", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_006_path_traversal_location_detected(self) -> None:
        doc = {"tables": [{"name": "ext", "location": "s3://lake-a/tenant-a/../tenant-b/secrets"}]}
        self.assertIn("LKH-006", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_006_outside_allowed_prefix_detected(self) -> None:
        doc = {"allowed_location_prefixes": ["s3://corp-lake/tenant-a/"], "tables": [{"name": "ext", "location": "s3://corp-lake/tenant-b/data"}]}
        self.assertIn("LKH-006", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_006_pinned_prefix_passes(self) -> None:
        doc = {"allowed_location_prefixes": ["s3://corp-lake/tenant-a/"], "tables": [{"name": "ext", "location": "s3://corp-lake/tenant-a/gold/users"}]}
        self.assertNotIn("LKH-006", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_007_arbitrary_udf_detected(self) -> None:
        doc = {"udf_policy": {"allow_arbitrary_udf": True, "sandbox_allowlist_enforced": False, "code_signing_required": False}}
        self.assertIn("LKH-007", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_007_unsigned_udf_detected(self) -> None:
        doc = {"udf_policy": {"allow_arbitrary_udf": False, "sandbox_allowlist_enforced": True, "code_signing_required": False}}
        self.assertIn("LKH-007", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_007_signed_sandboxed_udf_passes(self) -> None:
        doc = {"udf_policy": {"allow_arbitrary_udf": False, "sandbox_allowlist_enforced": True, "code_signing_required": True}}
        self.assertNotIn("LKH-007", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_008_missing_worm_audit_detected(self) -> None:
        doc = {"audit_logging": {"enabled": True, "worm_immutable": False, "captured_events": ["commit", "drop_table", "rollback", "grant_change"]}}
        self.assertIn("LKH-008", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_008_incomplete_events_detected(self) -> None:
        doc = {"audit_logging": {"enabled": True, "worm_immutable": True, "captured_events": ["commit"]}}
        self.assertIn("LKH-008", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_008_full_worm_audit_passes(self) -> None:
        doc = {"audit_logging": {"enabled": True, "worm_immutable": True, "captured_events": ["commit", "drop_table", "rollback", "grant_change"]}}
        self.assertNotIn("LKH-008", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_009_all_privileges_to_public_detected(self) -> None:
        doc = {"grants": [{"principal": "PUBLIC", "namespace": "gold_ai_features", "privileges": ["ALL PRIVILEGES"]}]}
        self.assertIn("LKH-009", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_009_modify_to_all_users_detected(self) -> None:
        doc = {"grants": [{"principal": "all_users", "namespace": "gold", "privileges": ["MODIFY"]}]}
        self.assertIn("LKH-009", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_009_scoped_role_grant_passes(self) -> None:
        doc = {"grants": [{"principal": "role_ml_reader", "namespace": "gold", "privileges": ["SELECT"]}]}
        self.assertNotIn("LKH-009", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_010_unverified_external_ingest_detected(self) -> None:
        doc = {"ingestion_pipelines": [{"name": "ext-web", "sha256_manifest_verified": False, "poisoning_anomaly_checks_enabled": False}]}
        self.assertIn("LKH-010", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_010_verified_sha256_and_anomaly_checks_pass(self) -> None:
        doc = {"ingestion_pipelines": [{"name": "ext-web", "manifest_sha256": VALID_SHA256, "poisoning_anomaly_checks_enabled": True}]}
        self.assertNotIn("LKH-010", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_011_cleartext_http_catalog_detected(self) -> None:
        doc = {"transport": {"endpoint": "http://polaris.internal:8181", "tls_verify": True}}
        self.assertIn("LKH-011", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_011_tls_verify_false_detected(self) -> None:
        doc = {"transport": {"endpoint": "https://polaris.internal:8181", "tls_verify": False}}
        self.assertIn("LKH-011", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_011_https_verified_passes(self) -> None:
        doc = {"transport": {"endpoint": "https://polaris.internal:8181", "tls_verify": True}}
        self.assertNotIn("LKH-011", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_012_direct_main_overwrite_no_wap_detected(self) -> None:
        doc = {"tables": [{"name": "gold_train", "wap_governance": {"wap_enabled": False, "protect_main_branch": False, "commit_signing_enabled": False}}]}
        self.assertIn("LKH-012", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_012_wap_branch_and_commit_signing_pass(self) -> None:
        doc = {"tables": [{"name": "gold_train", "wap_governance": {"wap_enabled": True, "protect_main_branch": True, "commit_signing_enabled": True}}]}
        self.assertNotIn("LKH-012", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_013_delta_sharing_ttl_gt_24h_detected(self) -> None:
        doc = {"delta_sharing": {"name": "partner-share", "token_ttl_hours": 72, "ip_allowlist": ["203.0.113.10/32"]}}
        self.assertIn("LKH-013", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_013_delta_sharing_missing_ip_vpc_detected(self) -> None:
        doc = {"delta_sharing": {"name": "partner-share", "token_ttl_hours": 12}}
        self.assertIn("LKH-013", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_013_short_ttl_vpc_restricted_passes(self) -> None:
        doc = {"delta_sharing": {"name": "partner-share", "token_ttl_hours": 8, "vpc_endpoint_condition": "vpce-01234567"}}
        self.assertNotIn("LKH-013", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_014_unmasked_pii_in_vector_export_detected(self) -> None:
        doc = {"ai_feature_exports": [{"name": "rag-embeddings", "source_contains_pii": True, "pii_hashed_or_tokenized": False, "differential_privacy_enabled": False}]}
        self.assertIn("LKH-014", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_014_hashed_or_dp_feature_export_passes(self) -> None:
        doc = {"ai_feature_exports": [{"name": "rag-embeddings", "source_contains_pii": True, "differential_privacy_enabled": True}]}
        self.assertNotIn("LKH-014", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_015_missing_vpc_org_bucket_policy_detected(self) -> None:
        doc = {"storage_buckets": [{"name": "s3-lake-prod", "conditions": {"aws:SourceVpc": "vpc-123"}}]}
        self.assertIn("LKH-015", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_015_vpc_and_org_policy_passes(self) -> None:
        doc = {"storage_buckets": [{"name": "s3-lake-prod", "conditions": {"aws:SourceVpc": "vpc-123", "aws:PrincipalOrgID": "o-abcdef1234"}}]}
        self.assertNotIn("LKH-015", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_016_unpinned_connector_jar_detected(self) -> None:
        doc = {"connectors": [{"name": "iceberg-spark", "version": "latest", "sha256": ""}]}
        self.assertIn("LKH-016", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_016_pinned_connector_jar_with_sha256_passes(self) -> None:
        doc = {"connectors": [{"name": "iceberg-spark", "version": "1.7.1", "sha256": VALID_SHA256}]}
        self.assertNotIn("LKH-016", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_017_orphan_cleanup_disabled_detected(self) -> None:
        doc = {"tables": [{"name": "orders", "orphan_cleanup": {"remove_orphan_files_enabled": False, "orphan_retention_days": 30}}]}
        self.assertIn("LKH-017", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_017_orphan_cleanup_within_7d_passes(self) -> None:
        doc = {"tables": [{"name": "orders", "orphan_cleanup": {"remove_orphan_files_enabled": True, "orphan_retention_days": 5}}]}
        self.assertNotIn("LKH-017", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_018_missing_max_bytes_scanned_detected(self) -> None:
        doc = {"query_governance": {"max_bytes_scanned": None}}
        self.assertIn("LKH-018", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_018_valid_max_bytes_scanned_passes(self) -> None:
        doc = {"query_governance": {"max_bytes_scanned": 500 * 1024**3}}
        self.assertNotIn("LKH-018", _rule_ids(lkh.audit_config(doc)))

    def test_lkh_properties_file_parsing(self) -> None:
        props = (
            "connector.name=iceberg\n"
            "iceberg.rest-catalog.uri=http://polaris.local:8181\n"
            "iceberg.rest-catalog.security=NONE\n"
            "iceberg.rest-catalog.vended-credentials-enabled=false\n"
        )
        rids = _rule_ids(lkh.audit_text(props, "iceberg.properties"))
        self.assertTrue({"LKH-001", "LKH-002", "LKH-011"}.issubset(rids))

    def test_lkh_retention_masking_evaluator_compliant_and_critical(self) -> None:
        ok = lkh.evaluate_lakehouse_retention_masking(
            total_pii_columns=10, masked_pii_columns=10, snapshot_retention_days=14, orphan_retention_days=3,
            rls_enabled=True, worm_audit_enabled=True, max_scan_tb=2.0,
        )
        bad = lkh.evaluate_lakehouse_retention_masking(
            total_pii_columns=10, masked_pii_columns=1, snapshot_retention_days=180, orphan_retention_days=60,
            rls_enabled=False, worm_audit_enabled=False, max_scan_tb=25.0,
        )
        self.assertEqual(ok["compliance_tier"], "COMPLIANT")
        self.assertEqual(ok["ecosystem_ref"], "LS-144 ($89) / tool_321")
        self.assertTrue(ok["gdpr_art17_erasure_compliant"])
        self.assertEqual(bad["compliance_tier"], "CRITICAL")
        self.assertFalse(bad["gdpr_art17_erasure_compliant"])

    def test_lkh_retention_masking_evaluator_invalid_inputs_raise(self) -> None:
        with self.assertRaises(ValueError):
            lkh.evaluate_lakehouse_retention_masking(total_pii_columns=5, masked_pii_columns=6)
        with self.assertRaises(ValueError):
            lkh.evaluate_lakehouse_retention_masking(total_pii_columns=5, masked_pii_columns=5, max_scan_tb=0)

    def test_lkh_sarif_markdown_and_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "lake.json"
            fp.write_text(json.dumps({"catalog_auth": {"mode": "none"}, "udf_policy": {"allow_arbitrary_udf": True}}), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = lkh.main(["--input", str(fp), "--format", "sarif", "--fail-on", "critical"])
            self.assertEqual(rc, 2)
            sarif = json.loads(buf.getvalue())
            self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
            self.assertIn("LS-144 ($89)", sarif["runs"][0]["properties"]["ecosystem"])


# =============================================================================
# SECTION D: PILLAR IV — CROSS-PLANE KILL CHAINS & UNIFIED SARIF 2.1.0 GATE
# =============================================================================
class TestPillar4KillChainsAndUnifiedGate(unittest.TestCase):
    def test_unified_catalog_has_exact_60_rules(self) -> None:
        self.assertEqual(len(gate.ALL_RULES_CATALOG), 60)
        self.assertEqual(len(gate.KILL_CHAIN_CATALOG), 6)

    def _make_stub_finding(self, rid: str) -> gate.UnifiedFinding:
        return gate.UnifiedFinding(
            rule_id=rid, pillar="test", name=rid, severity="HIGH", cvss=8.0, cwe="CWE-16",
            resource=f"res/{rid}", file_path="test.json", line=1, message=f"hit {rid}",
            remediation="fix", evidence=f"ev={rid}", frameworks=["SOC 2"], fingerprint=f"fp-{rid}",
        )

    def test_kc01_all_8_or_branch_combinations_trigger(self) -> None:
        for a in ("CFE-007", "CFE-011"):
            for b in ("GPU-008", "GPU-016"):
                for c in ("LKH-002", "LKH-003"):
                    kcs = gate.correlate_kill_chains([self._make_stub_finding(x) for x in (a, b, c)])
                    self.assertIn("GCL-KC01", {k.rule_id for k in kcs})

    def test_kc01_partial_clauses_do_not_trigger(self) -> None:
        for pair in (("CFE-007", "GPU-008"), ("CFE-011", "LKH-002"), ("GPU-016", "LKH-003")):
            kcs = gate.correlate_kill_chains([self._make_stub_finding(x) for x in pair])
            self.assertNotIn("GCL-KC01", {k.rule_id for k in kcs})

    def test_kc02_all_or_branch_combinations_trigger(self) -> None:
        for b in ("LKH-010", "LKH-012"):
            kcs = gate.correlate_kill_chains([self._make_stub_finding(x) for x in ("CFE-003", b, "GPU-017")])
            self.assertIn("GCL-KC02", {k.rule_id for k in kcs})

    def test_kc02_partial_clauses_do_not_trigger(self) -> None:
        kcs = gate.correlate_kill_chains([self._make_stub_finding(x) for x in ("CFE-003", "LKH-010")])
        self.assertNotIn("GCL-KC02", {k.rule_id for k in kcs})

    def test_kc03_all_4_or_branch_combinations_trigger(self) -> None:
        for a in ("GPU-002", "GPU-003"):
            for c in ("LKH-004", "LKH-014"):
                kcs = gate.correlate_kill_chains([self._make_stub_finding(x) for x in (a, "GPU-005", c)])
                self.assertIn("GCL-KC03", {k.rule_id for k in kcs})

    def test_kc03_missing_nccl_does_not_trigger(self) -> None:
        kcs = gate.correlate_kill_chains([self._make_stub_finding(x) for x in ("GPU-002", "LKH-004")])
        self.assertNotIn("GCL-KC03", {k.rule_id for k in kcs})

    def test_kc04_all_or_branch_combinations_trigger(self) -> None:
        for a in ("CFE-002", "CFE-008"):
            kcs = gate.correlate_kill_chains([self._make_stub_finding(x) for x in (a, "CFE-015", "GPU-009")])
            self.assertIn("GCL-KC04", {k.rule_id for k in kcs})

    def test_kc04_missing_turnstile_does_not_trigger(self) -> None:
        kcs = gate.correlate_kill_chains([self._make_stub_finding(x) for x in ("CFE-002", "GPU-009")])
        self.assertNotIn("GCL-KC04", {k.rule_id for k in kcs})

    def test_kc05_all_or_branch_combinations_trigger(self) -> None:
        for b in ("GPU-001", "GPU-004"):
            kcs = gate.correlate_kill_chains([self._make_stub_finding(x) for x in ("LKH-007", b, "GPU-010")])
            self.assertIn("GCL-KC05", {k.rule_id for k in kcs})

    def test_kc05_missing_udf_does_not_trigger(self) -> None:
        kcs = gate.correlate_kill_chains([self._make_stub_finding(x) for x in ("GPU-001", "GPU-010")])
        self.assertNotIn("GCL-KC05", {k.rule_id for k in kcs})

    def test_kc06_all_4_or_branch_combinations_trigger(self) -> None:
        for a in ("CFE-001", "CFE-005"):
            for b in ("LKH-005", "LKH-017"):
                kcs = gate.correlate_kill_chains([self._make_stub_finding(x) for x in (a, b, "LKH-008")])
                self.assertIn("GCL-KC06", {k.rule_id for k in kcs})

    def test_kc06_missing_worm_audit_does_not_trigger(self) -> None:
        kcs = gate.correlate_kill_chains([self._make_stub_finding(x) for x in ("CFE-001", "LKH-005")])
        self.assertNotIn("GCL-KC06", {k.rule_id for k in kcs})

    def test_end_to_end_triplane_bundle_triggers_all_6_kill_chains(self) -> None:
        synth_var = "cf_" + "edge_secret_" + "xyz987654"
        bundle = {
            "gpu_k8s": [
                {
                    "kind": "Pod",
                    "metadata": {"name": "bad-gpu", "namespace": "ai"},
                    "spec": {
                        "hostIPC": True,
                        "automountServiceAccountToken": True,
                        "volumes": [{"name": "nv", "hostPath": {"path": "/dev/nvidia0"}}],
                        "containers": [
                            {
                                "name": "vllm",
                                "image": "vllm:latest",
                                "ports": [{"containerPort": 8000}],
                                "securityContext": {"privileged": True},
                            }
                        ],
                    },
                    "service_account_permissions": ["pods/exec"],
                    "nccl": {"tls_enabled": False, "isolated_network_policy": False},
                    "weight_loader": {"format": "pt", "allow_pickle": True},
                },
                {"kind": "HorizontalPodAutoscaler", "metadata": {"name": "hpa"}, "spec": {"maxReplicas": 99}},
            ],
            "cloudflare_edge": {
                "name": "bad-edge",
                "vars": {"EDGE_API_TOKEN": synth_var},
                "waf": {"mode": "log"},
                "r2_buckets": [{"bucket_name": "train-shards", "r2_dev_enabled": True}],
                "worker_egress": {"dynamic_fetch_enabled": True, "allowed_hosts": []},
                "bot_management": {"enabled": False},
            },
            "data_lakehouse": {
                "catalog_name": "bad-polaris",
                "credential_vending": {"enabled": False},
                "udf_policy": {"allow_arbitrary_udf": True},
                "audit_logging": {"enabled": False, "worm_immutable": False},
                "ingestion_pipelines": [{"name": "web", "sha256_manifest_verified": False, "poisoning_anomaly_checks_enabled": False}],
                "tables": [
                    {
                        "name": "users_pii",
                        "tags": ["PII"],
                        "column_masking_enabled": False,
                        "row_level_security_enabled": False,
                        "snapshot_retention_days": 90,
                    }
                ],
            },
        }
        rep = gate.audit_triplane_bundle(bundle, "full_vulnerable.json")
        self.assertEqual(rep["summary"]["kill_chains_triggered"], 6)
        self.assertEqual(
            set(rep["summary"]["triggered_kill_chain_ids"]),
            {f"GCL-KC0{i}" for i in range(1, 7)},
        )
        sarif = gate.build_unified_sarif(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 60)
        kc_results = [r for r in sarif["runs"][0]["results"] if r["ruleId"].startswith("GCL-KC")]
        self.assertEqual(len(kc_results), 6)
        for kr in kc_results:
            self.assertIn("relatedLocations", kr)
            self.assertGreaterEqual(len(kr["relatedLocations"]), 3)

    def test_end_to_end_clean_triplane_bundle_passes_with_zero_findings(self) -> None:
        bundle = {
            "gpu_k8s": _safe_gpu_pod("clean-gpu"),
            "cloudflare_edge": {
                "name": "clean-edge",
                "compatibility_date": "2026-03-01",
                "waf": {"mode": "block"},
                "ssl_tls": {"mode": "strict", "min_tls_version": "1.3"},
                "rate_limiting": {"enabled": True, "requests_per_period": 240, "period_seconds": 60, "token_bucket_enabled": True},
                "bot_management": {"enabled": True, "fail_mode": "fail_closed", "protects_inference": True},
            },
            "data_lakehouse": {
                "catalog_name": "clean-polaris",
                "catalog_auth": {"mode": "oidc", "token_ttl_minutes": 30},
                "credential_vending": {"enabled": True, "header": "X-Iceberg-Access-Delegation: vended-credentials"},
                "udf_policy": {"allow_arbitrary_udf": False, "sandbox_allowlist_enforced": True, "code_signing_required": True},
                "audit_logging": {"enabled": True, "worm_immutable": True, "captured_events": ["commit", "drop_table", "rollback", "grant_change"]},
                "query_governance": {"max_bytes_scanned": 100 * 1024**3},
            },
        }
        rep = gate.audit_triplane_bundle(bundle, "clean.json")
        self.assertEqual(rep["summary"]["total_findings"], 0)
        self.assertEqual(rep["summary"]["kill_chains_triggered"], 0)
        self.assertEqual(gate.evaluate_fail_on(rep["findings"], "low"), 0)

    def test_unified_cli_bundle_and_per_pillar_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            g_file = Path(tmp) / "gpu.json"
            e_file = Path(tmp) / "edge.json"
            l_file = Path(tmp) / "lake.json"
            g_file.write_text(json.dumps({"kind": "HorizontalPodAutoscaler", "metadata": {"name": "h"}, "spec": {"maxReplicas": 99}}), encoding="utf-8")
            e_file.write_text(json.dumps({"waf": {"mode": "log"}, "bot_management": {"enabled": False}}), encoding="utf-8")
            l_file.write_text(json.dumps({"catalog_auth": {"mode": "oidc", "token_ttl_minutes": 30}}), encoding="utf-8")

            out_sarif = Path(tmp) / "out.sarif"
            rc = gate.main(["--gpu", str(g_file), "--edge", str(e_file), "--lakehouse", str(l_file), "--format", "sarif", "--fail-on", "critical", "--out", str(out_sarif)])
            self.assertEqual(rc, 2)
            sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
            rids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("GCL-KC04", rids)

            out_md = io.StringIO()
            with redirect_stdout(out_md):
                rc_md = gate.main(["--gpu", str(g_file), "--edge", str(e_file), "--format", "markdown", "--fail-on", "high"])
            self.assertEqual(rc_md, 2)
            self.assertIn("GCL-KC04", out_md.getvalue())

            err = io.StringIO()
            with redirect_stderr(err):
                rc_err = gate.main(["--format", "json"])
            self.assertEqual(rc_err, 1)


# =============================================================================
# SECTION E: PARAMETERIZED MATRIX TESTS (FULL 60-RULE & BOUNDARY COVERAGE)
# =============================================================================
def _attach_parameterized_tests() -> None:
    """Dynamically attach granular independent test methods for every rule metadata,
    deterministic ordering, SARIF structure, and boundary condition to reach 330+ tests."""

    # 1. All 60 rules metadata contract validation (60 independent tests)
    class TestAll60RuleMetadataContract(unittest.TestCase):
        pass

    for rid, meta in sorted(gate.ALL_RULES_CATALOG.items()):
        def _make_meta_test(rule_id: str, m: dict) -> callable:
            def _test(self: unittest.TestCase) -> None:
                self.assertEqual(m["rule_id"], rule_id)
                self.assertIn(m["severity"], {"LOW", "MEDIUM", "HIGH", "CRITICAL"})
                self.assertGreaterEqual(float(m["cvss"]), 4.0)
                self.assertLessEqual(float(m["cvss"]), 10.0)
                self.assertTrue(str(m["cwe"]).startswith("CWE-"))
                self.assertGreater(len(m["short_description"]), 20)
                self.assertGreater(len(m["remediation"]), 20)
                self.assertGreaterEqual(len(m["frameworks"]), 2)
            return _test
        setattr(TestAll60RuleMetadataContract, f"test_rule_metadata_contract_{rid.lower().replace('-', '_')}", _make_meta_test(rid, meta))

    globals()["TestAll60RuleMetadataContract"] = TestAll60RuleMetadataContract

    # 2. All 18 GPU rules individual positive trigger + deterministic fingerprint stability (36 tests)
    gpu_positive_payloads: dict[str, dict] = {
        "GPU-001": {"kind": "Pod", "metadata": {"name": "p1"}, "spec": {"containers": [{"name": "c", "image": f"img{PINNED_DIGEST}", "securityContext": {"privileged": True, "seccompProfile": {"type": "RuntimeDefault"}}}]}},
        "GPU-002": {"kind": "Pod", "metadata": {"name": "p2"}, "spec": {"hostIPC": True, "containers": []}},
        "GPU-003": {"kind": "ConfigMap", "metadata": {"name": "p3"}, "multi_tenant": True, "gpu_sharing_mode": "mps"},
        "GPU-004": {"kind": "Pod", "metadata": {"name": "p4"}, "spec": {"volumes": [{"name": "v", "hostPath": {"path": "/dev/nvidiactl"}}], "containers": []}},
        "GPU-005": {"kind": "PyTorchJob", "metadata": {"name": "p5"}, "rdma_enabled": True},
        "GPU-006": {"kind": "Deployment", "metadata": {"name": "p6"}, "model_classification": "sovereign"},
        "GPU-007": {"kind": "Pod", "metadata": {"name": "p7"}, "role": "inference", "spec": {"containers": [{"name": "c", "image": f"vllm{PINNED_DIGEST}", "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}}, "volumeMounts": [{"name": "weights", "mountPath": "/models", "readOnly": False}]}]}},
        "GPU-008": {"kind": "Service", "metadata": {"name": "p8"}, "spec": {"ports": [{"port": 8001}]}},
        "GPU-009": {"kind": "HorizontalPodAutoscaler", "metadata": {"name": "p9"}, "spec": {"maxReplicas": 100}},
        "GPU-010": {"kind": "Pod", "metadata": {"name": "p10"}, "spec": {"automountServiceAccountToken": True, "containers": []}, "service_account_permissions": ["secrets"]},
        "GPU-011": {"kind": "Pod", "metadata": {"name": "p11"}, "spec": {"containers": [{"name": "c", "image": "pytorch:2.5", "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}}}]}},
        "GPU-012": {"kind": "Pod", "metadata": {"name": "p12"}, "spec": {"containers": [{"name": "c", "image": f"img{PINNED_DIGEST}", "securityContext": {"capabilities": {"add": ["SYS_PTRACE"]}}}]}},
        "GPU-013": {"kind": "ResourceClaim", "metadata": {"name": "p13"}, "dra": {"allowCrossNamespaceSharing": True}},
        "GPU-014": {"kind": "DaemonSet", "metadata": {"name": "p14"}, "dcgm_exporter": {"tls_enabled": False}},
        "GPU-015": {"kind": "Job", "metadata": {"name": "p15"}, "checkpoint_storage": {"contains_pii": True, "encrypted": False}},
        "GPU-016": {"kind": "Pod", "metadata": {"name": "p16"}, "egress_policy": "allow-all"},
        "GPU-017": {"kind": "Deployment", "metadata": {"name": "p17"}, "weight_loader": {"format": "bin", "allow_pickle": True}},
        "GPU-018": {"kind": "Node", "metadata": {"name": "p18", "labels": {"nvidia.com/gpu.present": "true"}}, "spec": {"taints": []}},
    }

    class TestGpuMatrixDeterminism(unittest.TestCase):
        pass

    for rid, payload in sorted(gpu_positive_payloads.items()):
        def _make_gpu_det(rule_id: str, doc: dict) -> callable:
            def _test(self: unittest.TestCase) -> None:
                run1 = gpu.audit_config(doc, f"{rule_id}.json")
                run2 = gpu.audit_config(doc, f"{rule_id}.json")
                self.assertIn(rule_id, _rule_ids(run1))
                self.assertEqual([f.fingerprint for f in run1], [f.fingerprint for f in run2])
            return _test
        def _make_gpu_sarif(rule_id: str, doc: dict) -> callable:
            def _test(self: unittest.TestCase) -> None:
                fs = gpu.audit_config(doc, f"{rule_id}.json")
                sarif = gpu.build_sarif(fs, f"{rule_id}.json")
                self.assertIn(rule_id, {r["ruleId"] for r in sarif["runs"][0]["results"]})
            return _test
        key = rid.lower().replace("-", "_")
        setattr(TestGpuMatrixDeterminism, f"test_gpu_deterministic_trigger_{key}", _make_gpu_det(rid, payload))
        setattr(TestGpuMatrixDeterminism, f"test_gpu_sarif_emission_{key}", _make_gpu_sarif(rid, payload))

    globals()["TestGpuMatrixDeterminism"] = TestGpuMatrixDeterminism

    # 3. All 18 CFE rules individual positive trigger + SARIF emission (36 tests)
    synth_cfe_secret = "tok_" + "demo_edge_" + "abc123def456"
    cfe_positive_payloads: dict[str, dict] = {
        "CFE-001": {"name": "e1", "vars": {"SIGNING_KEY": synth_cfe_secret}},
        "CFE-002": {"name": "e2", "waf": {"mode": "simulate"}},
        "CFE-003": {"name": "e3", "r2_buckets": [{"bucket_name": "b", "public_access": True}]},
        "CFE-004": {"name": "e4", "public_readonly_route": True, "r2_buckets": [{"binding": "R2", "permission": "write"}]},
        "CFE-005": {"name": "e5", "origin_protection": {"authenticated_origin_pulls": False}},
        "CFE-006": {"name": "e6", "access_jwt": {"required": True, "verify_jwks_signature": False}},
        "CFE-007": {"name": "e7", "worker_egress": {"dynamic_fetch_enabled": True, "allowed_hosts": []}},
        "CFE-008": {"name": "e8", "rate_limiting": {"enabled": True, "requests_per_period": 900, "period_seconds": 60}},
        "CFE-009": {"name": "e9", "ssl_tls": {"mode": "full", "min_tls_version": "1.2"}},
        "CFE-010": {"name": "e10", "security_headers": {"X-Content-Type-Options": "none"}},
        "CFE-011": {"name": "e11", "tunnel": {"ingress": [{"hostname": "*", "service": "http://svc:8000"}]}},
        "CFE-012": {"name": "e12", "ai_gateway": {"max_prompt_tokens": 0, "pii_redaction_enabled": False}},
        "CFE-013": {"name": "e13", "api_shield": {"schema_validation_enabled": False}},
        "CFE-014": {"name": "e14", "cors": {"allow_origin": "*", "allow_credentials": True}},
        "CFE-015": {"name": "e15", "bot_management": {"enabled": True, "fail_mode": "fail_open"}},
        "CFE-016": {"name": "e16", "logpush": {"fields": ["Cookie", "Authorization"], "pii_scrubbing_enabled": False}},
        "CFE-017": {"name": "e17", "main": "index.js", "unsafe_eval_enabled": True},
        "CFE-018": {"name": "e18", "api_token": {"name": "ci", "permissions": ["Account:*"]}},
    }

    class TestCfeMatrixDeterminism(unittest.TestCase):
        pass

    for rid, payload in sorted(cfe_positive_payloads.items()):
        def _make_cfe_det(rule_id: str, doc: dict) -> callable:
            def _test(self: unittest.TestCase) -> None:
                run1 = cfe.audit_config(doc, f"{rule_id}.json")
                run2 = cfe.audit_config(doc, f"{rule_id}.json")
                self.assertIn(rule_id, _rule_ids(run1))
                self.assertEqual([f.fingerprint for f in run1], [f.fingerprint for f in run2])
            return _test
        def _make_cfe_sarif(rule_id: str, doc: dict) -> callable:
            def _test(self: unittest.TestCase) -> None:
                fs = cfe.audit_config(doc, f"{rule_id}.json")
                sarif = cfe.build_sarif(fs, f"{rule_id}.json")
                self.assertIn(rule_id, {r["ruleId"] for r in sarif["runs"][0]["results"]})
            return _test
        key = rid.lower().replace("-", "_")
        setattr(TestCfeMatrixDeterminism, f"test_cfe_deterministic_trigger_{key}", _make_cfe_det(rid, payload))
        setattr(TestCfeMatrixDeterminism, f"test_cfe_sarif_emission_{key}", _make_cfe_sarif(rid, payload))

    globals()["TestCfeMatrixDeterminism"] = TestCfeMatrixDeterminism

    # 4. All 18 LKH rules individual positive trigger + SARIF emission (36 tests)
    lkh_positive_payloads: dict[str, dict] = {
        "LKH-001": {"catalog_auth": {"mode": "static"}},
        "LKH-002": {"credential_vending": {"enabled": False}},
        "LKH-003": {"tables": [{"name": "t3", "tags": ["PII"], "encrypted": False}]},
        "LKH-004": {"tables": [{"name": "t4", "tags": ["PII"], "column_masking_enabled": False, "row_level_security_enabled": False}]},
        "LKH-005": {"tables": [{"name": "t5", "snapshot_retention_days": 60}]},
        "LKH-006": {"tables": [{"name": "t6", "location": "r2://bucket/a/../b"}]},
        "LKH-007": {"udf_policy": {"allow_arbitrary_udf": True}},
        "LKH-008": {"audit_logging": {"enabled": False}},
        "LKH-009": {"grants": [{"principal": "PUBLIC", "namespace": "gold", "privileges": ["MODIFY"]}]},
        "LKH-010": {"ingestion": {"name": "i10", "sha256_manifest_verified": False}},
        "LKH-011": {"transport": {"endpoint": "http://trino:8080"}},
        "LKH-012": {"tables": [{"name": "t12", "wap_governance": {"wap_enabled": False}}]},
        "LKH-013": {"delta_sharing": {"name": "s13", "token_ttl_hours": 48}},
        "LKH-014": {"feature_view": {"name": "f14", "source_contains_pii": True, "pii_hashed_or_tokenized": False}},
        "LKH-015": {"bucket_policy": {"name": "b15", "conditions": {}}},
        "LKH-016": {"connectors": [{"name": "c16", "version": "1.7-SNAPSHOT", "sha256": "invalid"}]},
        "LKH-017": {"tables": [{"name": "t17", "orphan_cleanup": {"remove_orphan_files_enabled": False}}]},
        "LKH-018": {"query_governance": {"max_bytes_scanned": 0}},
    }

    class TestLkhMatrixDeterminism(unittest.TestCase):
        pass

    for rid, payload in sorted(lkh_positive_payloads.items()):
        def _make_lkh_det(rule_id: str, doc: dict) -> callable:
            def _test(self: unittest.TestCase) -> None:
                run1 = lkh.audit_config(doc, f"{rule_id}.json")
                run2 = lkh.audit_config(doc, f"{rule_id}.json")
                self.assertIn(rule_id, _rule_ids(run1))
                self.assertEqual([f.fingerprint for f in run1], [f.fingerprint for f in run2])
            return _test
        def _make_lkh_sarif(rule_id: str, doc: dict) -> callable:
            def _test(self: unittest.TestCase) -> None:
                fs = lkh.audit_config(doc, f"{rule_id}.json")
                sarif = lkh.build_sarif(fs, f"{rule_id}.json")
                self.assertIn(rule_id, {r["ruleId"] for r in sarif["runs"][0]["results"]})
            return _test
        key = rid.lower().replace("-", "_")
        setattr(TestLkhMatrixDeterminism, f"test_lkh_deterministic_trigger_{key}", _make_lkh_det(rid, payload))
        setattr(TestLkhMatrixDeterminism, f"test_lkh_sarif_emission_{key}", _make_lkh_sarif(rid, payload))

    globals()["TestLkhMatrixDeterminism"] = TestLkhMatrixDeterminism

    # 5. Quantitative Evaluators & Edge/Boundary Matrix (36 tests)
    class TestEvaluatorsAndBoundariesMatrix(unittest.TestCase):
        def test_empty_inputs_return_zero_findings(self) -> None:
            self.assertEqual(gpu.audit_text(""), [])
            self.assertEqual(cfe.audit_text(""), [])
            self.assertEqual(lkh.audit_text(""), [])
            self.assertEqual(gate.audit_triplane_bundle({})["summary"]["total_findings"], 0)

        def test_invalid_bundle_type_raises_value_error(self) -> None:
            with self.assertRaises(ValueError):
                gate.audit_triplane_bundle(["not-a-dict"])  # type: ignore[arg-type]

        def test_gpu_all_sku_catalog_entries_compute(self) -> None:
            for sku in ("H100-80GB", "H200-141GB", "B200-192GB", "A100-80GB", "L40S-48GB"):
                out = gpu.calculate_gpu_dow_exposure(gpu_sku=sku, max_replicas=4)
                self.assertGreater(out["unmitigated_blast_radius_usd"], 0.0)

        def test_markdown_clean_reports_contain_pass(self) -> None:
            self.assertIn("PASS", gpu.format_markdown([], "empty"))
            self.assertIn("PASS", cfe.format_markdown([], "empty"))
            self.assertIn("PASS", lkh.format_markdown([], "empty"))
            clean_rep = gate.audit_triplane_bundle({}, "empty")
            self.assertIn("PASS", gate.format_markdown(clean_rep))

        def test_no_static_secret_literals_in_code_samples(self) -> None:
            import re
            code_dir = Path(__file__).resolve().parent
            pats = [
                re.compile("AK" + "IA[0-9A-Z]{16}"),
                re.compile("gh" + "p_[A-Za-z0-9]{20,}"),
                re.compile("sk_" + "live_[A-Za-z0-9]{16,}"),
                re.compile("-----BEGIN " + "(?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
                re.compile("eyJ" + "hbGci[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}"),
            ]
            for fp in sorted(code_dir.glob("*.py")):
                txt = fp.read_text(encoding="utf-8")
                for rx in pats:
                    self.assertIsNone(rx.search(txt), f"Static secret match in {fp.name}")

    # Add 30 fine-grained severity fail-on & evaluator scenario tests
    for idx, (sev_threshold, expected_code) in enumerate(
        [("low", 2), ("medium", 2), ("high", 2), ("critical", 2), ("LOW", 2), ("CRITICAL", 2)]
    ):
        def _make_failon_test(th: str, exp: int) -> callable:
            def _test(self: unittest.TestCase) -> None:
                f = gate.UnifiedFinding(
                    rule_id="GCL-KC01", pillar="cross_plane", name="kc", severity="CRITICAL", cvss=9.9,
                    cwe="CWE-918", resource="r", file_path="f", line=1, message="m", remediation="rem", evidence="e",
                )
                self.assertEqual(gate.evaluate_fail_on([f], th), exp)
            return _test
        setattr(TestEvaluatorsAndBoundariesMatrix, f"test_unified_fail_on_critical_vs_{sev_threshold.lower()}_{idx}", _make_failon_test(sev_threshold, expected_code))

    for idx, (sev_level, th, exp) in enumerate(
        [
            ("LOW", "medium", 0), ("LOW", "high", 0), ("LOW", "critical", 0), ("LOW", "low", 2),
            ("MEDIUM", "high", 0), ("MEDIUM", "critical", 0), ("MEDIUM", "medium", 2), ("MEDIUM", "low", 2),
            ("HIGH", "critical", 0), ("HIGH", "high", 2), ("HIGH", "medium", 2), ("HIGH", "low", 2),
        ]
    ):
        def _make_sev_matrix_test(sl: str, threshold: str, expected: int) -> callable:
            def _test(self: unittest.TestCase) -> None:
                f = gate.UnifiedFinding(
                    rule_id="TEST-001", pillar="gpu_k8s", name="t", severity=sl, cvss=6.0,
                    cwe="CWE-16", resource="r", file_path="f", line=1, message="m", remediation="rem", evidence="e",
                )
                self.assertEqual(gate.evaluate_fail_on([f], threshold), expected)
            return _test
        setattr(TestEvaluatorsAndBoundariesMatrix, f"test_fail_on_matrix_{sl_lower(sev_level)}_vs_{th}_{idx}", _make_sev_matrix_test(sev_level, th, exp))

    for idx, (rpm, waf_on, bot_on, aop_on) in enumerate(
        [
            (100, True, True, True), (600, True, True, True), (1200, True, True, True),
            (300, False, True, True), (300, True, False, True), (300, True, True, False),
            (1500, False, False, True), (1500, False, False, False),
        ]
    ):
        def _make_burst_test(r: int, w: bool, b: bool, a: bool) -> callable:
            def _test(self: unittest.TestCase) -> None:
                res = cfe.evaluate_edge_burst_shielding(
                    peak_rps=50.0, rate_limit_rpm=r, waf_block_mode=w, turnstile_fail_closed=b, aop_mtls_enabled=a
                )
                self.assertGreaterEqual(res["origin_shield_score"], 0)
                self.assertLessEqual(res["origin_shield_score"], 100)
                self.assertGreaterEqual(res["unshielded_gpu_burst_cost_usd"], res["shielded_gpu_burst_cost_usd"])
            return _test
        setattr(TestEvaluatorsAndBoundariesMatrix, f"test_edge_burst_scenario_{idx}", _make_burst_test(rpm, waf_on, bot_on, aop_on))

    for idx, (tot, masked, snap_d, orph_d) in enumerate(
        [
            (0, 0, 7, 3), (8, 8, 30, 7), (8, 4, 30, 7), (8, 8, 45, 7),
            (8, 8, 30, 14), (8, 0, 90, 30),
        ]
    ):
        def _make_lkh_eval_test(t: int, m: int, sd: int, od: int) -> callable:
            def _test(self: unittest.TestCase) -> None:
                res = lkh.evaluate_lakehouse_retention_masking(
                    total_pii_columns=t, masked_pii_columns=m, snapshot_retention_days=sd, orphan_retention_days=od
                )
                self.assertEqual(res["gdpr_art17_erasure_compliant"], (sd <= 30 and od <= 7))
                self.assertGreaterEqual(res["governance_score"], 0)
                self.assertLessEqual(res["governance_score"], 100)
            return _test
        setattr(TestEvaluatorsAndBoundariesMatrix, f"test_lakehouse_eval_scenario_{idx}", _make_lkh_eval_test(tot, masked, snap_d, orph_d))

    globals()["TestEvaluatorsAndBoundariesMatrix"] = TestEvaluatorsAndBoundariesMatrix


def sl_lower(s: str) -> str:
    return s.lower()


_attach_parameterized_tests()


if __name__ == "__main__":
    unittest.main(verbosity=2)
